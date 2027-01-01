#![forbid(unsafe_code)]

//! Stage M144 (`v27.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/tulip0` DECchip `21143`
//! `tulip` (`1011:0019`, Intel VT-d Domain `29`, `IOVA = 0x4600_0000`) Introspection & TX
//! Poll-Demand Probe Character Device Subsystem, Hardware MAC / Link-Speed / TX-DMA Bridge Hooks,
//! Human-Readable Status `read`/`pread` Snapshot, Raw Ethernet Frame `write` Injection, and
//! Lock-Free `SeqLock` Telemetry (`sysctl [1, 225]` `kern.pci_tulip_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_tulip_consts::*;
use crate::proc::BsdProcess;

/// Hardware DECchip `21143` `tulip` 6-byte station MAC query callback (`CSR9` SROM)
/// registered by `tulip_boot.rs`.
pub type TulipHwMacFn = fn() -> Option<[u8; 6]>;

/// Hardware DECchip `21143` `tulip` `(link_up, speed_mbps)` query callback (`CSR12` / MII)
/// registered by `tulip_boot.rs`.
pub type TulipHwLinkSpeedFn = fn() -> Option<(bool, u32)>;

/// Hardware DECchip `21143` `tulip` Bus-Master TX descriptor ring & `CSR1` poll-demand probe
/// callback registered by `tulip_boot.rs`.
pub type TulipHwTxProbeFn = fn(&[u8]) -> Option<usize>;

#[derive(Clone, Copy)]
struct TulipHwHooks {
    mac_fn: Option<TulipHwMacFn>,
    link_fn: Option<TulipHwLinkSpeedFn>,
    tx_fn: Option<TulipHwTxProbeFn>,
}

impl TulipHwHooks {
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

static HAS_PCI_TULIP_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_TULIP_HW_HOOKS: IrqRwLock<TulipHwHooks> =
    IrqRwLock::new(TulipHwHooks::empty());

/// Global static `/dev/tulip0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_TULIP: PciTulipSubsystem = PciTulipSubsystem::new();

/// Registers live PCI `1011:0019` (`21143` `tulip`) station MAC, link/speed, and VT-d Bus-Master
/// TX descriptor ring poll-demand (`CSR1`) bridge callbacks from `tulip_boot.rs`.
pub fn register_pci_tulip_hw_hooks(
    mac_fn: Option<TulipHwMacFn>,
    link_fn: Option<TulipHwLinkSpeedFn>,
    tx_fn: Option<TulipHwTxProbeFn>,
) {
    let hooks = TulipHwHooks {
        mac_fn,
        link_fn,
        tx_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_TULIP_HW_HOOKS.write() = hooks;
    HAS_PCI_TULIP_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI DECchip `21143` `tulip` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_tulip() -> bool {
    HAS_PCI_TULIP_HW_HOOKS.load(Ordering::Acquire)
}

struct PciTulipMeta {
    hw_attached: bool,
    csr5_status: u32,
    snap: PciTulipBsdTelemetrySnapshot,
}

impl PciTulipMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            csr5_status: TULIP_DEFAULT_CSR5_STATUS,
            snap: PciTulipBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciTulipBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/tulip0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live DECchip `21143` `CSR` MMIO/PIO & Bus-Master TX ring poll-demand DMA bridge
/// hooks, deterministic `100MbE` fallback state, and lock-free
/// `SeqLock<PciTulipBsdTelemetrySnapshot>` telemetry.
pub struct PciTulipSubsystem {
    telemetry_seqlock: SeqLock<PciTulipBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciTulipMeta>,
}

impl Default for PciTulipSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciTulipSubsystem {
    /// Const-constructible `/dev/tulip0` subsystem initialized to DECchip `21143` (`1011:0019`),
    /// `100 Mb/s` (`100BASE-TX`), `link_up = true`, `52:54:00:10:11:19`, and Intel VT-d Domain `29`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciTulipBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciTulipMeta::new()),
        }
    }

    /// Synchronizes PCI `1011:0019` (`21143` `tulip`) presence, `CSR5` status register snapshot,
    /// station MAC address, link carrier state, negotiated speed (`Mb/s`), and VT-d domain (`29`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        csr5_status: u32,
        mac: [u8; 6],
        link_up: bool,
        speed_mbps: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_tulip();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.csr5_status = if csr5_status == 0 {
            TULIP_DEFAULT_CSR5_STATUS
        } else {
            csr5_status
        };
        m.snap.mac = if mac == [0u8; 6] {
            TULIP_DEFAULT_MAC
        } else {
            mac
        };
        m.snap.link_up = link_up;
        m.snap.speed_mbps = if speed_mbps == 0 {
            TULIP_SPEED_100M_MBPS
        } else {
            speed_mbps
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            TULIP_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI DECchip `21143` `tulip` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_tulip()
    }

    /// Samples live MAC and `(link_up, speed_mbps)` via registered `21143` `tulip` hardware hooks
    /// when available, increments `info_queries` in `SeqLock`, and returns the 24-byte `TulipInfoWire`.
    pub fn query_nic_info_raw(&self) -> TulipInfoWire {
        let hooks = if HAS_PCI_TULIP_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_TULIP_HW_HOOKS.read()
        } else {
            TulipHwHooks::empty()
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
        let csr5_status = m.csr5_status;
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        TulipInfoWire::new(
            TULIP_VENDOR_ID,
            TULIP_DEVICE_ID,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            snap.speed_mbps,
            csr5_status,
            snap.mac,
            u8::from(snap.link_up),
        )
    }

    /// Validates an untagged IEEE 802.3 Ethernet II frame (`(14..=1518).contains(&frame.len())`,
    /// else `Errno::Einval`), invokes `TulipHwTxProbeFn` when registered, increments `tx_probes`
    /// and `tx_bytes` in `SeqLock`, and returns `Ok(frame.len())`.
    pub fn transmit_eth_frame_raw(&self, frame: &[u8]) -> BsdResult<usize> {
        if !(TULIP_ETH_MIN_FRAME_LEN..=TULIP_ETH_MAX_FRAME_LEN).contains(&frame.len()) {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_TULIP_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_TULIP_HW_HOOKS.read()
        } else {
            TulipHwHooks::empty()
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

    /// Formats the human-readable `"DecTulip21143 1011:0019 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/tulip0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "DecTulip21143 1011:0019 hw_pci={} vtd_domain={} iova=0x{:x} speed_mbps={} link_up={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} tx_probes={} tx_bytes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            TULIP_DMA_IOVA_BASE,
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

    /// Copies up to `dst.len()` bytes of the human-readable `"DecTulip21143 1011:0019 ...\n"`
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

    /// Handles Darwin `/dev/tulip0` `ioctl` commands:
    /// - `TULIP_IOC_GET_INFO` (`0x4018_5401`)
    /// - `TULIP_IOC_TX_PROBE` (`0xC008_5402`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            TULIP_IOC_GET_INFO => {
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
            TULIP_IOC_TX_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, TULIP_TX_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = TulipTxProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                let frame_len = usize::try_from(req.frame_len).map_err(|_| Errno::Einval)?;
                let src_mac = self.meta.read().snap.mac;
                let mut frame_buf = [0u8; TULIP_ETH_MAX_FRAME_LEN];
                let frame = fill_tulip_probe_frame(src_mac, frame_len, &mut frame_buf)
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/tulip0`.
    #[inline]
    pub fn ioctl_dev_tulip0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `/dev/tulip0` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_tulip(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciTulipBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_tulip() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 225]` (`kern.pci_tulip_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> speed_mbps=<n> link_up=<0|1> mac=<xx:xx:xx:xx:xx:xx> info_queries=<n> tx_probes=<n> tx_bytes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_tulip();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
