#![forbid(unsafe_code)]

//! Stage M139 (`v26.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/rtl8139_0` Realtek `RTL8139C+`
//! (`10ec:8139`, Intel VT-d Domain `28`, `IOVA = 0x4500_0000`) Introspection & 4-Slot TX DMA Probe
//! Character Device Subsystem, Hardware MAC / Link-Speed / TX-DMA Bridge Hooks, Human-Readable
//! Status `read`/`pread` Snapshot, Raw Ethernet Frame `write` Injection, and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 220]` `kern.pci_rtl8139_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_rtl8139_consts::*;
use crate::proc::BsdProcess;

/// Hardware `RTL8139C+` 6-byte station MAC query callback (`IDR0..IDR5`)
/// registered by `rtl8139_boot.rs`.
pub type Rtl8139HwMacFn = fn() -> Option<[u8; 6]>;

/// Hardware `RTL8139C+` `(link_up, speed_mbps)` query callback (`MSR` / `BMSR`)
/// registered by `rtl8139_boot.rs`.
pub type Rtl8139HwLinkSpeedFn = fn() -> Option<(bool, u32)>;

/// Hardware `RTL8139C+` 4-slot Bus-Master TX DMA (`TSAD0..3` / `TSD0..3`) probe callback
/// registered by `rtl8139_boot.rs`.
pub type Rtl8139HwTxProbeFn = fn(&[u8]) -> Option<usize>;

#[derive(Clone, Copy)]
struct Rtl8139HwHooks {
    mac_fn: Option<Rtl8139HwMacFn>,
    link_fn: Option<Rtl8139HwLinkSpeedFn>,
    tx_fn: Option<Rtl8139HwTxProbeFn>,
}

impl Rtl8139HwHooks {
    const fn empty() -> Self {
        Self {
            mac_fn: None,
            link_fn: None,
            tx_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.mac_fn.is_some() || self.link_fn.is_some() || self.tx_fn.is_some()
    }
}

static HAS_PCI_RTL8139_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_RTL8139_HW_HOOKS: IrqRwLock<Rtl8139HwHooks> =
    IrqRwLock::new(Rtl8139HwHooks::empty());

/// Global static `/dev/rtl8139_0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_RTL8139: PciRtl8139Subsystem = PciRtl8139Subsystem::new();

/// Registers live PCI `10ec:8139` (`RTL8139C+`) station MAC, link/speed, and VT-d Bus-Master
/// 4-slot TX DMA bridge callbacks from `rtl8139_boot.rs`.
pub fn register_pci_rtl8139_hw_hooks(
    mac_fn: Option<Rtl8139HwMacFn>,
    link_fn: Option<Rtl8139HwLinkSpeedFn>,
    tx_fn: Option<Rtl8139HwTxProbeFn>,
) {
    let hooks = Rtl8139HwHooks {
        mac_fn,
        link_fn,
        tx_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_RTL8139_HW_HOOKS.write() = hooks;
    HAS_PCI_RTL8139_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `RTL8139C+` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_rtl8139() -> bool {
    HAS_PCI_RTL8139_HW_HOOKS.load(Ordering::Acquire)
}

struct PciRtl8139Meta {
    hw_attached: bool,
    hw_rev: u32,
    snap: PciRtl8139BsdTelemetrySnapshot,
}

impl PciRtl8139Meta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            hw_rev: RTL8139_DEFAULT_HW_REV,
            snap: PciRtl8139BsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciRtl8139BsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/rtl8139_0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live `RTL8139C+` MMIO/PIO & 4-slot Bus-Master TX DMA bridge hooks, deterministic
/// `100MbE` fallback state, and lock-free `SeqLock<PciRtl8139BsdTelemetrySnapshot>` telemetry.
pub struct PciRtl8139Subsystem {
    telemetry_seqlock: SeqLock<PciRtl8139BsdTelemetrySnapshot>,
    meta: IrqRwLock<PciRtl8139Meta>,
}

impl Default for PciRtl8139Subsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciRtl8139Subsystem {
    /// Const-constructible `/dev/rtl8139_0` subsystem initialized to Realtek `10ec:8139`,
    /// `100 Mb/s` (`100BASE-TX`), `link_up = true`, `52:54:00:10:ec:39`, and Intel VT-d Domain `28`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciRtl8139BsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciRtl8139Meta::new()),
        }
    }

    /// Synchronizes PCI `10ec:8139` (`RTL8139C+`) presence, `TCR` hardware revision,
    /// station MAC address, link carrier state, negotiated speed (`Mb/s`), and VT-d domain (`28`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        hw_rev: u32,
        mac: [u8; 6],
        link_up: bool,
        speed_mbps: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_rtl8139();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.hw_rev = if hw_rev == 0 {
            RTL8139_DEFAULT_HW_REV
        } else {
            hw_rev
        };
        m.snap.mac = if mac == [0u8; 6] {
            RTL8139_DEFAULT_MAC
        } else {
            mac
        };
        m.snap.link_up = link_up;
        m.snap.speed_mbps = if speed_mbps == 0 {
            RTL8139_SPEED_100M_MBPS
        } else {
            speed_mbps
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            RTL8139_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `RTL8139C+` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_rtl8139()
    }

    /// Samples live MAC and `(link_up, speed_mbps)` via registered `RTL8139C+` hardware hooks when
    /// available, increments `info_queries` in `SeqLock`, and returns the 24-byte `Rtl8139InfoWire`.
    pub fn query_nic_info_raw(&self) -> Rtl8139InfoWire {
        let hooks = if HAS_PCI_RTL8139_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_RTL8139_HW_HOOKS.read()
        } else {
            Rtl8139HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_mac = hooks.mac_fn.and_then(|f| f());
        let hw_link = hooks.link_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some(mac) = hw_mac {
            if mac != [0u8; 6] {
                m.snap.mac = mac;
            }
        }
        if let Some((link_up, speed_mbps)) = hw_link {
            m.snap.link_up = link_up;
            if speed_mbps > 0 {
                m.snap.speed_mbps = speed_mbps;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let hw_rev = m.hw_rev;
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        Rtl8139InfoWire::new(
            RTL8139_VENDOR_ID,
            RTL8139_DEVICE_ID,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            snap.speed_mbps,
            hw_rev,
            snap.mac,
            u8::from(snap.link_up),
        )
    }

    /// Validates an untagged IEEE 802.3 Ethernet II frame (`(14..=1518).contains(&frame.len())`,
    /// else `Errno::Einval`), invokes `Rtl8139HwTxProbeFn` when registered, increments `tx_probes`
    /// and `tx_bytes` in `SeqLock`, and returns `Ok(frame.len())`.
    pub fn transmit_eth_frame_raw(&self, frame: &[u8]) -> BsdResult<usize> {
        if !(RTL8139_ETH_MIN_FRAME_LEN..=RTL8139_ETH_MAX_FRAME_LEN).contains(&frame.len()) {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_RTL8139_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_RTL8139_HW_HOOKS.read()
        } else {
            Rtl8139HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        if let Some(tx_fn) = hooks.tx_fn {
            let _ = tx_fn(frame);
        }

        let mut m = self.meta.write();
        m.snap.tx_probes = m.snap.tx_probes.saturating_add(1);
        m.snap.tx_bytes = m.snap.tx_bytes.saturating_add(frame.len() as u64);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(frame.len())
    }

    /// Formats the human-readable `"RealtekRtl8139 10ec:8139 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/rtl8139_0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "RealtekRtl8139 10ec:8139 hw_pci={} vtd_domain={} iova=0x{:x} speed_mbps={} link_up={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} tx_probes={} tx_bytes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            RTL8139_DMA_IOVA_BASE,
            snap.speed_mbps,
            u8::from(snap.link_up),
            snap.mac[0],
            snap.mac[1],
            snap.mac[2],
            snap.mac[3],
            snap.mac[4],
            snap.mac[5],
            snap.info_queries,
            snap.tx_probes,
            snap.tx_bytes,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"RealtekRtl8139 10ec:8139 ...\n"`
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

    /// VFS `write` / `write_at` entry point submitting a raw Ethernet frame (`14..=1518` bytes).
    #[inline]
    pub fn write_at(&self, _offset: usize, src: &[u8]) -> BsdResult<usize> {
        self.transmit_eth_frame_raw(src)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status_snapshot().len(), true)
    }

    /// Handles Darwin `/dev/rtl8139_0` `ioctl` commands:
    /// - `RTL8139_IOC_GET_INFO` (`0x4018_5201`)
    /// - `RTL8139_IOC_TX_PROBE` (`0xC008_5202`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            RTL8139_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_nic_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            RTL8139_IOC_TX_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, RTL8139_TX_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = Rtl8139TxProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                let frame_len = usize::try_from(req.frame_len).map_err(|_| Errno::Einval)?;
                let src_mac = self.meta.read().snap.mac;
                let mut frame_buf = [0u8; RTL8139_ETH_MAX_FRAME_LEN];
                let frame = fill_rtl8139_probe_frame(src_mac, frame_len, &mut frame_buf)
                    .ok_or(Errno::Einval)?;
                self.transmit_eth_frame_raw(frame)?;
                let tx_pkts = u32::try_from(self.telemetry_snapshot().tx_probes).unwrap_or(u32::MAX);
                req.out_tx_pkts = tx_pkts;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/rtl8139_0`.
    #[inline]
    pub fn ioctl_dev_rtl8139(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching `/dev/rtl8139_0` device node naming.
    #[inline]
    pub fn ioctl_dev_rtl8139_0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciRtl8139BsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_rtl8139() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 220]` (`kern.pci_rtl8139_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> speed_mbps=<n> link_up=<0|1> mac=<xx:xx:xx:xx:xx:xx> info_queries=<n> tx_probes=<n> tx_bytes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_rtl8139();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
