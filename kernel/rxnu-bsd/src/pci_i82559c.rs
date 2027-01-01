#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/fxp0` Intel
//! `82559C` Fast Ethernet (`i82559c`, `8086:1229`, Secondary PCIe Bus `05:00.0` behind `00:1e.4`
//! `pcie-root-port` `rp5`, Intel VT-d Domain `38`, `IOVA = 0x4F00_0000`) Device Introspection &
//! PORT Self-Test / Command Unit (CU) Loopback DMA Probe Character Device Subsystem, Hardware
//! Bridge Hooks, Deterministic Fallback State, Human-Readable Status `read`/`pread` Snapshot, and
//! Lock-Free `SeqLock` Telemetry (`sysctl [1, 270]` `kern.pci_i82559c_summary`).

#[path = "pci_i82559c_ext.rs"]
mod pci_i82559c_ext;

use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_i82559c_consts::*;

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

static HAS_PCI_I82559C_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_I82559C_HW_HOOKS: IrqRwLock<I82559cHwHooks> =
    IrqRwLock::new(I82559cHwHooks::empty());

/// Global static `/dev/fxp0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_I82559C: PciI82559cSubsystem = PciI82559cSubsystem::new();

/// Registers live PCI `8086:1229` (`i82559c` / `fxp0`) device info and PORT self-test / CU DMA
/// probe bridge callbacks from `i82559c_boot.rs`.
pub fn register_pci_i82559c_hw_hooks(
    info_fn: Option<I82559cHwInfoFn>,
    probe_fn: Option<I82559cHwProbeFn>,
) {
    let hooks = I82559cHwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_I82559C_HW_HOOKS.write() = hooks;
    HAS_PCI_I82559C_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `i82559c` (`8086:1229`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_i82559c() -> bool {
    HAS_PCI_I82559C_HW_HOOKS.load(Ordering::Acquire)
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

/// Kernel-wide `/dev/fxp0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live Intel `82559C` (`8086:1229`) secondary PCIe bus CSR MMIO & CU/PORT DMA
/// probe bridge hooks, deterministic CU command counter fallback, and lock-free
/// `SeqLock<PciI82559cBsdTelemetrySnapshot>` telemetry.
pub struct PciI82559cSubsystem {
    telemetry_seqlock: SeqLock<PciI82559cBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciI82559cMeta>,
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
            meta: IrqRwLock::new(PciI82559cMeta::new()),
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
        let mut m = self.meta.write();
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
        self.meta.read().hw_attached || has_hw_pci_i82559c()
    }

    /// Returns the cumulative completed Command Unit (CU) DMA operations tracked by the subsystem.
    #[inline]
    pub fn cu_cmds_completed(&self) -> u32 {
        self.meta.read().cu_cmds_completed
    }

    /// Samples `(pci_bus, mac_addr, link_speed_mbps, bar0_len_bytes, dma_iova_base)` via
    /// `I82559cHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `I82559cInfoWire`.
    pub fn query_device_info_raw(&self) -> I82559cInfoWire {
        let hooks = if HAS_PCI_I82559C_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_I82559C_HW_HOOKS.read()
        } else {
            I82559cHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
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

        let hooks = if HAS_PCI_I82559C_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_I82559C_HW_HOOKS.read()
        } else {
            I82559cHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, payload_len, probe_cookie));

        let mut m = self.meta.write();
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
        let m = self.meta.read();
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
}
