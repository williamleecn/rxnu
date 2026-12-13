#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — 100% `#![forbid(unsafe_code)]` BSD `/dev/mptsas0` LSI
//! `SAS1068E` Fusion-MPT SAS (`mptsas1068`, `1000:0054`, Secondary PCIe Bus `06:00.0` behind
//! `00:1e.5` `pcie-root-port` `rp6`, Intel VT-d Domain `39`, `IOVA = 0x5000_0000`) HBA
//! Introspection & MPI `INQUIRY` / `READ CAPACITY(10)` DMA Probe Character Device Subsystem,
//! Hardware Bridge Hooks, Deterministic Fallback State, Human-Readable Status `read`/`pread`
//! Snapshot, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 275]` `kern.pci_mptsas_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_mptsas_consts::*;
use crate::proc::BsdProcess;

/// Hardware LSI `SAS1068E` (`1000:0054`)
/// `(pci_bus, sas_address, bar1_len_bytes, target0_blocks, dma_iova_base)`
/// HBA query callback registered by `mptsas_boot.rs`.
pub type MptsasHwInfoFn = fn() -> Option<(u8, u64, u64, u64, u64)>;

/// Hardware LSI `SAS1068E` (`1000:0054`) Fusion-MPT MPI `INQUIRY` (`op = 1`) /
/// `READ CAPACITY(10)` (`op = 2`) DMA probe callback
/// `(op, target_id, probe_tag) -> Some((ioc_status, mpi_cmds_completed, product_or_blocks))`
/// registered by `mptsas_boot.rs`.
pub type MptsasHwProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct MptsasHwHooks {
    info_fn: Option<MptsasHwInfoFn>,
    probe_fn: Option<MptsasHwProbeFn>,
}

impl MptsasHwHooks {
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

static GLOBAL_PCI_MPTSAS_HW_HOOKS: IrqSpinLock<MptsasHwHooks> =
    IrqSpinLock::new(MptsasHwHooks::empty());

/// Global static `/dev/mptsas0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_MPTSAS: PciMptsasSubsystem = PciMptsasSubsystem::new();

/// Registers live PCI `1000:0054` (`mptsas1068` / `mptsas0`) HBA info and Fusion-MPT MPI SCSI I/O
/// DMA probe bridge callbacks from `mptsas_boot.rs`.
pub fn register_pci_mptsas_hw_hooks(
    info_fn: Option<MptsasHwInfoFn>,
    probe_fn: Option<MptsasHwProbeFn>,
) {
    *GLOBAL_PCI_MPTSAS_HW_HOOKS.lock() = MptsasHwHooks { info_fn, probe_fn };
}

/// Returns `true` when live PCI `mptsas1068` (`1000:0054`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_mptsas() -> bool {
    GLOBAL_PCI_MPTSAS_HW_HOOKS.lock().is_present()
}

struct PciMptsasMeta {
    hw_attached: bool,
    mpi_cmds_completed: u32,
    last_caller_pid: u32,
    last_op: u32,
    last_target_id: u32,
    last_probe_tag: u64,
    last_ioc_status: u32,
    last_mpi_cmds_completed: u32,
    last_product_or_blocks: u64,
    snap: PciMptsasBsdTelemetrySnapshot,
}

impl PciMptsasMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            mpi_cmds_completed: 0,
            last_caller_pid: 0,
            last_op: MPTSAS_PROBE_OP_INQUIRY,
            last_target_id: 0,
            last_probe_tag: 0,
            last_ioc_status: MPTSAS_IOC_STATUS_OK,
            last_mpi_cmds_completed: 0,
            last_product_or_blocks: 0,
            snap: PciMptsasBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciMptsasBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    #[inline]
    fn eval_fallback_probe(&mut self, op: u32) -> (u32, u32, u64) {
        self.mpi_cmds_completed = self.mpi_cmds_completed.saturating_add(1);
        let out_val = if op == MPTSAS_PROBE_OP_INQUIRY {
            MPTSAS_INQUIRY_PRODUCT_LE_DEFAULT
        } else {
            self.snap.target0_blocks
        };
        (MPTSAS_IOC_STATUS_OK, self.mpi_cmds_completed, out_val)
    }
}

/// Kernel-wide `/dev/mptsas0` character device subsystem backed by `IrqSpinLock` writer
/// serialization, live LSI `SAS1068E` (`1000:0054`) secondary PCIe bus BAR1 MMIO & Fusion-MPT MPI
/// DMA probe bridge hooks, deterministic MPI command counter fallback, and lock-free
/// `SeqLock<PciMptsasBsdTelemetrySnapshot>` telemetry.
pub struct PciMptsasSubsystem {
    telemetry_seqlock: SeqLock<PciMptsasBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PciMptsasMeta>,
}

impl Default for PciMptsasSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciMptsasSubsystem {
    /// Const-constructible `/dev/mptsas0` subsystem initialized to LSI `SAS1068E` (`1000:0054`),
    /// secondary PCIe `pci_bus = 6` (`06:00.0` behind `00:1e.5` `rp6`), `ports = 8`,
    /// `sas_address = 0x5258_4E55_0000_0039`, `bar1_len_bytes = 16384`, `target0_blocks = 2048`,
    /// `dma_iova_base = 0x5000_0000`, and Intel VT-d Domain `39`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciMptsasBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PciMptsasMeta::new()),
        }
    }

    /// Synchronizes PCI `1000:0054` (`mptsas1068`) presence, secondary PCIe bus number, 64-bit SAS
    /// address, MMIO BAR1 byte span, Target 0 block capacity, VT-d DMA IOVA base, and Intel VT-d
    /// domain (`39`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        sas_address: u64,
        bar1_len_bytes: u64,
        target0_blocks: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_mptsas();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            MPTSAS_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.sas_address = if sas_address == 0 {
            MPTSAS_SAS_ADDRESS_DEFAULT
        } else {
            sas_address
        };
        m.snap.bar1_len_bytes = if bar1_len_bytes == 0 {
            MPTSAS_BAR1_LEN_BYTES_DEFAULT
        } else {
            bar1_len_bytes
        };
        m.snap.target0_blocks = if target0_blocks == 0 {
            MPTSAS_TARGET0_BLOCKS_DEFAULT
        } else {
            target0_blocks
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            MPTSAS_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            MPTSAS_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `mptsas1068` (`1000:0054`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_pci_mptsas()
    }

    /// Returns the cumulative completed Fusion-MPT MPI SCSI I/O operations tracked by the
    /// subsystem.
    #[inline]
    pub fn mpi_cmds_completed(&self) -> u32 {
        self.meta.lock().mpi_cmds_completed
    }

    /// Samples `(pci_bus, sas_address, bar1_len_bytes, target0_blocks, dma_iova_base)` via
    /// `MptsasHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `MptsasInfoWire`.
    pub fn query_device_info_raw(&self) -> MptsasInfoWire {
        let hooks = *GLOBAL_PCI_MPTSAS_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.lock();
        if let Some((pci_bus, sas_address, bar1_len_bytes, target0_blocks, dma_iova_base)) = hw_info
        {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if sas_address != 0 {
                m.snap.sas_address = sas_address;
            }
            if bar1_len_bytes != 0 {
                m.snap.bar1_len_bytes = bar1_len_bytes;
            }
            if target0_blocks != 0 {
                m.snap.target0_blocks = target0_blocks;
            }
            if dma_iova_base != 0 {
                m.snap.dma_iova_base = dma_iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        MptsasInfoWire::new(
            MPTSAS_BSD_VENDOR_ID,
            MPTSAS_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.sas_address,
            snap.bar1_len_bytes,
            snap.target0_blocks,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_hba_info_raw()` across BSD PCI storage HBA subsystems.
    #[inline]
    pub fn query_hba_info_raw(&self) -> MptsasInfoWire {
        self.query_device_info_raw()
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> MptsasInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) LSI `SAS1068E` Fusion-MPT MPI DMA
    /// probe: validates `op` (`1` = `MPTSAS_PROBE_OP_INQUIRY` or `2` =
    /// `MPTSAS_PROBE_OP_READ_CAPACITY10`) and `target_id < 8` (`Errno::Einval` otherwise), invokes
    /// `MptsasHwProbeFn` when registered (or deterministic
    /// `(0, next_mpi_cmds_completed, if op == 1 { u64::from_le_bytes(*b"LSI-SAS1") } else { target0_blocks })`
    /// fallback), increments `mpi_probes`, and updates `SeqLock`.
    pub fn submit_dma_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        target_id: u32,
        probe_tag: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if op != MPTSAS_PROBE_OP_INQUIRY && op != MPTSAS_PROBE_OP_READ_CAPACITY10 {
            return Err(Errno::Einval);
        }
        if target_id >= MPTSAS_MAX_TARGETS {
            return Err(Errno::Einval);
        }

        let hooks = *GLOBAL_PCI_MPTSAS_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, target_id, probe_tag));

        let mut m = self.meta.lock();
        let (ioc_status, mpi_cmds_completed, product_or_blocks) = match hw_res {
            Some((status, completed, out_val)) => {
                m.mpi_cmds_completed = completed;
                (status, completed, out_val)
            }
            None => m.eval_fallback_probe(op),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_target_id = target_id;
        m.last_probe_tag = probe_tag;
        m.last_ioc_status = ioc_status;
        m.last_mpi_cmds_completed = mpi_cmds_completed;
        m.last_product_or_blocks = product_or_blocks;
        m.snap.mpi_probes = m.snap.mpi_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((ioc_status, mpi_cmds_completed, product_or_blocks))
    }

    /// Returns `(caller_pid, op, target_id, probe_tag, ioc_status, mpi_cmds_completed, product_or_blocks)`
    /// recorded by the most recent `/dev/mptsas0` MPI DMA probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.lock();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_target_id,
            m.last_probe_tag,
            m.last_ioc_status,
            m.last_mpi_cmds_completed,
            m.last_product_or_blocks,
        )
    }

    /// Buffer-based Darwin `/dev/mptsas0` `ioctl` dispatcher:
    /// - `MPTSAS_IOC_GET_INFO` (`0x4028_5301`, `40` bytes)
    /// - `MPTSAS_IOC_DMA_PROBE` (`0xC020_5302`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MPTSAS_IOC_GET_INFO => {
                if arg_buf.len() < MPTSAS_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..MPTSAS_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(MPTSAS_INFO_WIRE_LEN)
            }
            MPTSAS_IOC_DMA_PROBE => {
                if arg_buf.len() < MPTSAS_DMA_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = MptsasDmaProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (ioc_status, mpi_cmds_completed, product_or_blocks) = self
                    .submit_dma_probe_raw(
                        caller_pid,
                        caller_euid,
                        req.op,
                        req.target_id,
                        req.probe_tag,
                    )?;
                req.out_ioc_status = ioc_status;
                req.out_mpi_cmds_completed = mpi_cmds_completed;
                req.out_product_or_blocks = product_or_blocks;
                let out = req.encode();
                arg_buf[..MPTSAS_DMA_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(MPTSAS_DMA_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/mptsas0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            MPTSAS_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; MPTSAS_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            MPTSAS_IOC_DMA_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, MPTSAS_DMA_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; MPTSAS_DMA_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/mptsas0`.
    #[inline]
    pub fn ioctl_dev_mptsas0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `mptsas` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_mptsas(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"MPTSAS0 1000:0054 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/mptsas0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "MPTSAS0 1000:0054 hw_pci={} vtd_domain={} pci_bus={} ports={} iova=0x{:x} bar1_len={} sas_addr=0x{:016x} target0_blocks={} info_queries={} mpi_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.ports,
            snap.dma_iova_base,
            snap.bar1_len_bytes,
            snap.sas_address,
            snap.target0_blocks,
            snap.info_queries,
            snap.mpi_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"MPTSAS0 1000:0054 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciMptsasBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_mptsas() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 275]` (`kern.pci_mptsas_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} ports={} info_queries={} mpi_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_mptsas();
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

    /// Resets HBA presence, MPI command counter, probe history, and telemetry counters back to
    /// initial defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_mptsas();
        let mut m = self.meta.lock();
        *m = PciMptsasMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
