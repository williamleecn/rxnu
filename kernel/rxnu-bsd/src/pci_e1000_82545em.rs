#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Bicentennial Phase XL) — 100% `#![forbid(unsafe_code)]` BSD `/dev/em0`
//! Intel `82545EM` Gigabit Ethernet (`e1000-82545em`, `8086:100F`, Secondary PCIe Bus `07:00.0`
//! behind `00:1e.6` `pcie-root-port` `rp7`, completing full `Bus 0..=7` 8-bus ECAM, Intel VT-d
//! Domain `40`, `IOVA = 0x5100_0000`) Device Introspection & EEPROM/PHY + TX Descriptor Ring DMA
//! Probe Character Device Subsystem, Hardware Bridge Hooks, Deterministic Fallback State,
//! Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 280]` `kern.pci_e1000_82545em_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_e1000_82545em_consts::*;
use crate::proc::BsdProcess;

/// Hardware Intel `82545EM` (`8086:100F`)
/// `(pci_bus, mac, speed_mbps, bar0_len_bytes, dma_iova_base)`
/// device query callback registered by `e1000_82545em_boot.rs`.
pub type Em82545HwInfoFn = fn() -> Option<(u8, [u8; 6], u32, u64, u64)>;

/// Hardware Intel `82545EM` (`8086:100F`) EEPROM/MDIC PHY (`op = 1`) & TX Descriptor Ring DMA
/// (`op = 2`) probe callback
/// `(op, frame_len, probe_tag) -> Some((out_status, out_dma_ops_completed, out_digest_or_phy))`
/// registered by `e1000_82545em_boot.rs`.
pub type Em82545HwProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct Em82545HwHooks {
    info_fn: Option<Em82545HwInfoFn>,
    probe_fn: Option<Em82545HwProbeFn>,
}

impl Em82545HwHooks {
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

static GLOBAL_PCI_E1000_82545EM_HW_HOOKS: IrqSpinLock<Em82545HwHooks> =
    IrqSpinLock::new(Em82545HwHooks::empty());

/// Global static `/dev/em0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_E1000_82545EM: PciE100082545emSubsystem = PciE100082545emSubsystem::new();

/// Registers live PCI `8086:100F` (`e1000-82545em` / `em0`) device info and EEPROM/PHY + TX DMA
/// ring probe bridge callbacks from `e1000_82545em_boot.rs`.
pub fn register_pci_e1000_82545em_hw_hooks(
    info_fn: Option<Em82545HwInfoFn>,
    probe_fn: Option<Em82545HwProbeFn>,
) {
    *GLOBAL_PCI_E1000_82545EM_HW_HOOKS.lock() = Em82545HwHooks { info_fn, probe_fn };
}

/// Returns `true` when live PCI `e1000-82545em` (`8086:100F`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_e1000_82545em() -> bool {
    GLOBAL_PCI_E1000_82545EM_HW_HOOKS.lock().is_present()
}

struct PciE100082545emMeta {
    hw_attached: bool,
    dma_ops_completed: u32,
    last_caller_pid: u32,
    last_op: u32,
    last_frame_len: u32,
    last_probe_tag: u64,
    last_status: u32,
    last_dma_ops_completed: u32,
    last_digest_or_phy: u64,
    snap: PciE100082545emBsdTelemetrySnapshot,
}

impl PciE100082545emMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            dma_ops_completed: 0,
            last_caller_pid: 0,
            last_op: EM82545_PROBE_OP_EEPROM_PHY,
            last_frame_len: 0,
            last_probe_tag: 0,
            last_status: EM82545_PROBE_STATUS_OK,
            last_dma_ops_completed: 0,
            last_digest_or_phy: 0,
            snap: PciE100082545emBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciE100082545emBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    #[inline]
    fn eval_fallback_probe(&mut self, probe_tag: u64) -> (u32, u32, u64) {
        self.dma_ops_completed = self.dma_ops_completed.saturating_add(1);
        (
            EM82545_PROBE_STATUS_OK,
            self.dma_ops_completed,
            EM82545_FALLBACK_PHY_SIGNATURE ^ probe_tag,
        )
    }
}

/// Kernel-wide `/dev/em0` character device subsystem backed by `IrqSpinLock` writer
/// serialization, live Intel `82545EM` (`8086:100F`) secondary PCIe bus `07:00.0` CSR MMIO &
/// EEPROM/PHY + TX ring DMA probe bridge hooks, deterministic DMA operation counter fallback, and
/// lock-free `SeqLock<PciE100082545emBsdTelemetrySnapshot>` telemetry.
pub struct PciE100082545emSubsystem {
    telemetry_seqlock: SeqLock<PciE100082545emBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PciE100082545emMeta>,
}

impl Default for PciE100082545emSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciE100082545emSubsystem {
    /// Const-constructible `/dev/em0` subsystem initialized to Intel `82545EM` (`8086:100F`),
    /// secondary PCIe `pci_bus = 7` (`07:00.0` behind `00:1e.6` `rp7`),
    /// `mac = 52:54:00:80:86:0F`, `speed_mbps = 1000`, `bar0_len_bytes = 131_072`,
    /// `dma_iova_base = 0x5100_0000`, and Intel VT-d Domain `40`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciE100082545emBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PciE100082545emMeta::new()),
        }
    }

    /// Synchronizes PCI `8086:100F` (`e1000-82545em`) presence, secondary PCIe bus number, station
    /// MAC address, negotiated link speed (`Mb/s`), CSR MMIO BAR0 byte span, VT-d DMA IOVA base,
    /// and Intel VT-d domain (`40`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        mac: [u8; 6],
        speed_mbps: u32,
        bar0_len_bytes: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_e1000_82545em();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            EM82545_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.mac = if mac == [0u8; 6] {
            EM82545_DEFAULT_MAC
        } else {
            mac
        };
        m.snap.speed_mbps = if speed_mbps == 0 {
            EM82545_SPEED_MBPS_DEFAULT
        } else {
            speed_mbps
        };
        m.snap.bar0_len_bytes = if bar0_len_bytes == 0 {
            EM82545_BAR0_LEN_BYTES_DEFAULT
        } else {
            bar0_len_bytes
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            EM82545_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            EM82545_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `e1000-82545em` (`8086:100F`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_pci_e1000_82545em()
    }

    /// Returns the cumulative completed `82545EM` DMA/PHY probe operations tracked by `/dev/em0`.
    #[inline]
    pub fn dma_ops_completed(&self) -> u32 {
        self.meta.lock().dma_ops_completed
    }

    /// Samples `(pci_bus, mac, speed_mbps, bar0_len_bytes, dma_iova_base)` via
    /// `Em82545HwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `Em82545InfoWire`.
    pub fn query_device_info_raw(&self) -> Em82545InfoWire {
        let hooks = *GLOBAL_PCI_E1000_82545EM_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.lock();
        if let Some((pci_bus, mac, speed_mbps, bar0_len_bytes, dma_iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if mac != [0u8; 6] {
                m.snap.mac = mac;
            }
            if speed_mbps != 0 {
                m.snap.speed_mbps = speed_mbps;
            }
            if bar0_len_bytes != 0 {
                m.snap.bar0_len_bytes = bar0_len_bytes;
            }
            if dma_iova_base != 0 {
                m.snap.dma_iova_base = dma_iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        Em82545InfoWire::new(
            EM82545_BSD_VENDOR_ID,
            EM82545_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.mac,
            snap.speed_mbps,
            snap.bar0_len_bytes,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_nic_info_raw()` across BSD PCI network device subsystems.
    #[inline]
    pub fn query_nic_info_raw(&self) -> Em82545InfoWire {
        self.query_device_info_raw()
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> Em82545InfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) Intel `82545EM` DMA probe:
    /// validates `op` (`1` = `EM82545_PROBE_OP_EEPROM_PHY` with `frame_len <= 1514`, or
    /// `2` = `EM82545_PROBE_OP_TX_DMA_RING` with `64 <= frame_len <= 1514`, returning
    /// `Errno::Einval` otherwise), invokes `Em82545HwProbeFn` when registered (or deterministic
    /// `(0, next_dma_ops, 0x8086_100F_0141_0C20 ^ probe_tag)` fallback), increments `dma_probes`,
    /// and updates `SeqLock`.
    pub fn submit_dma_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        frame_len: u32,
        probe_tag: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        match op {
            EM82545_PROBE_OP_EEPROM_PHY => {
                if frame_len > EM82545_MAX_FRAME_LEN {
                    return Err(Errno::Einval);
                }
            }
            EM82545_PROBE_OP_TX_DMA_RING => {
                if !(EM82545_MIN_TX_FRAME_LEN..=EM82545_MAX_FRAME_LEN).contains(&frame_len) {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }

        let hooks = *GLOBAL_PCI_E1000_82545EM_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, frame_len, probe_tag));

        let mut m = self.meta.lock();
        let (out_status, out_dma_ops_completed, out_digest_or_phy) = match hw_res {
            Some((status, completed, digest)) => {
                m.dma_ops_completed = completed;
                (status, completed, digest)
            }
            None => m.eval_fallback_probe(probe_tag),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_frame_len = frame_len;
        m.last_probe_tag = probe_tag;
        m.last_status = out_status;
        m.last_dma_ops_completed = out_dma_ops_completed;
        m.last_digest_or_phy = out_digest_or_phy;
        m.snap.dma_probes = m.snap.dma_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((out_status, out_dma_ops_completed, out_digest_or_phy))
    }

    /// Returns `(caller_pid, op, frame_len, probe_tag, status, dma_ops_completed, digest_or_phy)`
    /// recorded by the most recent `/dev/em0` DMA probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.lock();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_frame_len,
            m.last_probe_tag,
            m.last_status,
            m.last_dma_ops_completed,
            m.last_digest_or_phy,
        )
    }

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
        let mut m = self.meta.lock();
        *m = PciE100082545emMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
