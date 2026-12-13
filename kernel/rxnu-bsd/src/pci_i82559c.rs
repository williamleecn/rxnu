#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/fxp0` Intel
//! `82559C` Fast Ethernet (`i82559c`, `8086:1229`, Secondary PCIe Bus `05:00.0` behind `00:1e.4`
//! `pcie-root-port` `rp5`, Intel VT-d Domain `38`, `IOVA = 0x4F00_0000`) Device Introspection &
//! PORT Self-Test / Command Unit (CU) Loopback DMA Probe Character Device Subsystem, Hardware
//! Bridge Hooks, Deterministic Fallback State, Human-Readable Status `read`/`pread` Snapshot, and
//! Lock-Free `SeqLock` Telemetry (`sysctl [1, 270]` `kern.pci_i82559c_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_i82559c_consts::*;
use crate::proc::BsdProcess;

/// Hardware Intel `82559C` (`8086:1229`)
/// `(pci_bus, mac_addr, link_speed_mbps, bar0_len_bytes, dma_iova_base)`
/// device query callback registered by `i82559c_boot.rs`.
pub type I82559cHwInfoFn = fn() -> Option<(u8, [u8; 6], u16, u64, u64)>;

/// Hardware Intel `82559C` (`8086:1229`) PORT self-test / CU dump & loopback TX DMA probe callback
/// `(op, payload_len, probe_cookie) -> Some((selftest_status, cu_cmds_completed, echo_cookie))`
/// registered by `i82559c_boot.rs`.
pub type I82559cHwProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct I82559cHwHooks {
    info_fn: Option<I82559cHwInfoFn>,
    probe_fn: Option<I82559cHwProbeFn>,
}

impl I82559cHwHooks {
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

static GLOBAL_PCI_I82559C_HW_HOOKS: IrqSpinLock<I82559cHwHooks> =
    IrqSpinLock::new(I82559cHwHooks::empty());

/// Global static `/dev/fxp0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_I82559C: PciI82559cSubsystem = PciI82559cSubsystem::new();

/// Registers live PCI `8086:1229` (`i82559c` / `fxp0`) device info and PORT self-test / CU DMA
/// probe bridge callbacks from `i82559c_boot.rs`.
pub fn register_pci_i82559c_hw_hooks(
    info_fn: Option<I82559cHwInfoFn>,
    probe_fn: Option<I82559cHwProbeFn>,
) {
    *GLOBAL_PCI_I82559C_HW_HOOKS.lock() = I82559cHwHooks { info_fn, probe_fn };
}

/// Returns `true` when live PCI `i82559c` (`8086:1229`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_i82559c() -> bool {
    GLOBAL_PCI_I82559C_HW_HOOKS.lock().is_present()
}

struct PciI82559cMeta {
    hw_attached: bool,
    cu_cmds_completed: u32,
    last_caller_pid: u32,
    last_op: u32,
    last_payload_len: u32,
    last_probe_cookie: u64,
    last_selftest_status: u32,
    last_cu_cmds_completed: u32,
    last_echo_cookie: u64,
    snap: PciI82559cBsdTelemetrySnapshot,
}

impl PciI82559cMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            cu_cmds_completed: 0,
            last_caller_pid: 0,
            last_op: FXP_PROBE_OP_SELFTEST_CU_DUMP,
            last_payload_len: 0,
            last_probe_cookie: 0,
            last_selftest_status: FXP_SELFTEST_STATUS_OK,
            last_cu_cmds_completed: 0,
            last_echo_cookie: 0,
            snap: PciI82559cBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciI82559cBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    #[inline]
    fn eval_fallback_probe(&mut self, probe_cookie: u64) -> (u32, u32, u64) {
        self.cu_cmds_completed = self.cu_cmds_completed.saturating_add(1);
        (FXP_SELFTEST_STATUS_OK, self.cu_cmds_completed, probe_cookie)
    }
}

/// Kernel-wide `/dev/fxp0` character device subsystem backed by `IrqSpinLock` writer
/// serialization, live Intel `82559C` (`8086:1229`) secondary PCIe bus CSR MMIO & CU/PORT DMA
/// probe bridge hooks, deterministic CU command counter fallback, and lock-free
/// `SeqLock<PciI82559cBsdTelemetrySnapshot>` telemetry.
pub struct PciI82559cSubsystem {
    telemetry_seqlock: SeqLock<PciI82559cBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PciI82559cMeta>,
}

impl Default for PciI82559cSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciI82559cSubsystem {
    /// Const-constructible `/dev/fxp0` subsystem initialized to Intel `82559C` (`8086:1229`),
    /// secondary PCIe `pci_bus = 5` (`05:00.0` behind `00:1e.4` `rp5`),
    /// `mac_addr = 52:54:00:80:86:29`, `link_speed_mbps = 100`, `bar0_len_bytes = 4096`,
    /// `dma_iova_base = 0x4F00_0000`, and Intel VT-d Domain `38`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciI82559cBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PciI82559cMeta::new()),
        }
    }

    /// Synchronizes PCI `8086:1229` (`i82559c`) presence, secondary PCIe bus number, station MAC
    /// address, negotiated link speed (`Mb/s`), CSR MMIO BAR0 byte span, VT-d DMA IOVA base, and
    /// Intel VT-d domain (`38`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        mac_addr: [u8; 6],
        link_speed_mbps: u16,
        bar0_len_bytes: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_i82559c();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            FXP_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.mac_addr = if mac_addr == [0u8; 6] {
            FXP_DEFAULT_MAC
        } else {
            mac_addr
        };
        m.snap.link_speed_mbps = if link_speed_mbps == 0 {
            FXP_LINK_SPEED_MBPS_DEFAULT
        } else {
            link_speed_mbps
        };
        m.snap.bar0_len_bytes = if bar0_len_bytes == 0 {
            FXP_BAR0_LEN_BYTES_DEFAULT
        } else {
            bar0_len_bytes
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            FXP_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            FXP_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `i82559c` (`8086:1229`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_pci_i82559c()
    }

    /// Returns the cumulative completed Command Unit (CU) DMA operations tracked by the subsystem.
    #[inline]
    pub fn cu_cmds_completed(&self) -> u32 {
        self.meta.lock().cu_cmds_completed
    }

    /// Samples `(pci_bus, mac_addr, link_speed_mbps, bar0_len_bytes, dma_iova_base)` via
    /// `I82559cHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `I82559cInfoWire`.
    pub fn query_device_info_raw(&self) -> I82559cInfoWire {
        let hooks = *GLOBAL_PCI_I82559C_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.lock();
        if let Some((pci_bus, mac_addr, link_speed_mbps, bar0_len_bytes, dma_iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if mac_addr != [0u8; 6] {
                m.snap.mac_addr = mac_addr;
            }
            if link_speed_mbps != 0 {
                m.snap.link_speed_mbps = link_speed_mbps;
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

        I82559cInfoWire::new(
            FXP_BSD_VENDOR_ID,
            FXP_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.mac_addr,
            snap.link_speed_mbps,
            snap.bar0_len_bytes,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_nic_info_raw()` across BSD PCI network device subsystems.
    #[inline]
    pub fn query_nic_info_raw(&self) -> I82559cInfoWire {
        self.query_device_info_raw()
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> I82559cInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) Intel `82559C` DMA probe:
    /// validates `op` (`1` = `FXP_PROBE_OP_SELFTEST_CU_DUMP` with `payload_len <= 1500`, or
    /// `2` = `FXP_PROBE_OP_LOOPBACK_TX` with `14 <= payload_len <= 1500`, returning
    /// `Errno::Einval` otherwise), invokes `I82559cHwProbeFn` when registered (or deterministic
    /// `(0, next_cu_cmds_completed, probe_cookie)` fallback), increments `dma_probes`, and updates
    /// `SeqLock`.
    pub fn submit_dma_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        payload_len: u32,
        probe_cookie: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        match op {
            FXP_PROBE_OP_SELFTEST_CU_DUMP => {
                if payload_len > FXP_MAX_PAYLOAD_LEN {
                    return Err(Errno::Einval);
                }
            }
            FXP_PROBE_OP_LOOPBACK_TX => {
                if !(FXP_MIN_LOOPBACK_TX_LEN..=FXP_MAX_PAYLOAD_LEN).contains(&payload_len) {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }

        let hooks = *GLOBAL_PCI_I82559C_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, payload_len, probe_cookie));

        let mut m = self.meta.lock();
        let (selftest_status, cu_cmds_completed, echo_cookie) = match hw_res {
            Some((status, completed, echoed)) => {
                m.cu_cmds_completed = completed;
                (status, completed, echoed)
            }
            None => m.eval_fallback_probe(probe_cookie),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_payload_len = payload_len;
        m.last_probe_cookie = probe_cookie;
        m.last_selftest_status = selftest_status;
        m.last_cu_cmds_completed = cu_cmds_completed;
        m.last_echo_cookie = echo_cookie;
        m.snap.dma_probes = m.snap.dma_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((selftest_status, cu_cmds_completed, echo_cookie))
    }

    /// Returns `(caller_pid, op, payload_len, probe_cookie, selftest_status, cu_cmds_completed, echo_cookie)`
    /// recorded by the most recent `/dev/fxp0` DMA probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.lock();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_payload_len,
            m.last_probe_cookie,
            m.last_selftest_status,
            m.last_cu_cmds_completed,
            m.last_echo_cookie,
        )
    }

    /// Buffer-based Darwin `/dev/fxp0` `ioctl` dispatcher:
    /// - `FXP_IOC_GET_INFO` (`0x4020_4601`, `32` bytes)
    /// - `FXP_IOC_DMA_PROBE` (`0xC020_4602`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            FXP_IOC_GET_INFO => {
                if arg_buf.len() < FXP_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..FXP_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(FXP_INFO_WIRE_LEN)
            }
            FXP_IOC_DMA_PROBE => {
                if arg_buf.len() < FXP_DMA_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = I82559cDmaProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (selftest_status, cu_cmds_completed, echo_cookie) = self.submit_dma_probe_raw(
                    caller_pid,
                    caller_euid,
                    req.op,
                    req.payload_len,
                    req.probe_cookie,
                )?;
                req.out_selftest_status = selftest_status;
                req.out_cu_cmds_completed = cu_cmds_completed;
                req.out_echo_cookie = echo_cookie;
                let out = req.encode();
                arg_buf[..FXP_DMA_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(FXP_DMA_PROBE_WIRE_LEN)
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

    /// Virtual-address Darwin `/dev/fxp0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            FXP_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; FXP_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            FXP_IOC_DMA_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, FXP_DMA_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; FXP_DMA_PROBE_WIRE_LEN];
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/fxp0`.
    #[inline]
    pub fn ioctl_dev_fxp0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `fxp` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_fxp(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `i82559c` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_i82559c(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"FXP0 8086:1229 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/fxp0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "FXP0 8086:1229 hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} bar0_len={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} dma_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.bar0_len_bytes,
            snap.link_speed_mbps,
            snap.mac_addr[0],
            snap.mac_addr[1],
            snap.mac_addr[2],
            snap.mac_addr[3],
            snap.mac_addr[4],
            snap.mac_addr[5],
            snap.info_queries,
            snap.dma_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"FXP0 8086:1229 ...\n"`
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
    pub fn telemetry_snapshot(&self) -> PciI82559cBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_i82559c() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 270]` (`kern.pci_i82559c_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} speed_mbps={} info_queries={} dma_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_i82559c();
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

    /// Resets device presence, CU command counter, probe history, and telemetry counters back to
    /// initial defaults while preserving monotonic even-parity `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_i82559c();
        let mut m = self.meta.lock();
        *m = PciI82559cMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
