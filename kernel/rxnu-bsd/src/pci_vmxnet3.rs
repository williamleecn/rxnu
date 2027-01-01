#![forbid(unsafe_code)]

//! Stage M134 (`v25.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vmxnet0` VMware `vmxnet3`
//! Paravirtual `10GbE` Introspection & TX Ring Probe Character Device Subsystem (`15ad:07b0`,
//! Intel VT-d Domain `27`, `IOVA = 0x4400_0000`), Hardware MAC / Link-Speed / TX-Ring Bridge Hooks,
//! Human-Readable Status `read`/`pread` Snapshot, Raw Ethernet Frame `write` Injection, and
//! Lock-Free `SeqLock` Telemetry (`sysctl [1, 215]` `kern.pci_vmxnet3_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_vmxnet3_consts::*;
use crate::proc::BsdProcess;

/// Hardware `vmxnet3` 6-byte station MAC query callback (`CMD_GET_PERM_MAC_LO/HI`)
/// registered by `vmxnet3_boot.rs`.
pub type Vmxnet3HwMacFn = fn() -> Option<[u8; 6]>;

/// Hardware `vmxnet3` `(link_up, speed_mbps)` query callback (`CMD_GET_LINK`)
/// registered by `vmxnet3_boot.rs`.
pub type Vmxnet3HwLinkSpeedFn = fn() -> Option<(bool, u32)>;

/// Hardware `vmxnet3` Bus-Master TX descriptor ring transmit probe callback
/// registered by `vmxnet3_boot.rs`.
pub type Vmxnet3HwTxProbeFn = fn(&[u8]) -> Option<usize>;

#[derive(Clone, Copy)]
struct Vmxnet3HwHooks {
    mac_fn: Option<Vmxnet3HwMacFn>,
    link_fn: Option<Vmxnet3HwLinkSpeedFn>,
    tx_fn: Option<Vmxnet3HwTxProbeFn>,
}

impl Vmxnet3HwHooks {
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

static HAS_PCI_VMXNET3_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_VMXNET3_HW_HOOKS: IrqRwLock<Vmxnet3HwHooks> =
    IrqRwLock::new(Vmxnet3HwHooks::empty());

/// Global static `/dev/vmxnet0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_VMXNET3: PciVmxnet3Subsystem = PciVmxnet3Subsystem::new();

/// Registers live PCIe `15ad:07b0` (`vmxnet3`) station MAC, link/speed, and VT-d Bus-Master
/// TX descriptor ring bridge callbacks from `vmxnet3_boot.rs`.
pub fn register_pci_vmxnet3_hw_hooks(
    mac_fn: Option<Vmxnet3HwMacFn>,
    link_fn: Option<Vmxnet3HwLinkSpeedFn>,
    tx_fn: Option<Vmxnet3HwTxProbeFn>,
) {
    let hooks = Vmxnet3HwHooks {
        mac_fn,
        link_fn,
        tx_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_VMXNET3_HW_HOOKS.write() = hooks;
    HAS_PCI_VMXNET3_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `vmxnet3` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_vmxnet3() -> bool {
    HAS_PCI_VMXNET3_HW_HOOKS.load(Ordering::Acquire)
}

struct PciVmxnet3Meta {
    hw_attached: bool,
    ver_mask: u32,
    snap: PciVmxnet3BsdTelemetrySnapshot,
}

impl PciVmxnet3Meta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            ver_mask: VMXNET3_DEFAULT_VER_MASK,
            snap: PciVmxnet3BsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciVmxnet3BsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/vmxnet0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live `vmxnet3` BAR0/BAR1 & Bus-Master TX-ring DMA bridge hooks, deterministic
/// `10GbE` fallback state, and lock-free `SeqLock<PciVmxnet3BsdTelemetrySnapshot>` telemetry.
pub struct PciVmxnet3Subsystem {
    telemetry_seqlock: SeqLock<PciVmxnet3BsdTelemetrySnapshot>,
    meta: IrqRwLock<PciVmxnet3Meta>,
}

impl Default for PciVmxnet3Subsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVmxnet3Subsystem {
    /// Const-constructible `/dev/vmxnet0` subsystem initialized to VMware `15ad:07b0`,
    /// `10_000 Mb/s` (`10GbE`), `link_up = true`, `52:54:00:15:ad:07`, and Intel VT-d Domain `27`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciVmxnet3BsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciVmxnet3Meta::new()),
        }
    }

    /// Synchronizes PCIe `15ad:07b0` (`vmxnet3`) presence, `VRRS`/`UVRS` version mask,
    /// station MAC address, link carrier state, negotiated speed (`Mb/s`), and VT-d domain (`27`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        ver_mask: u32,
        mac: [u8; 6],
        link_up: bool,
        speed_mbps: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_vmxnet3();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.ver_mask = if ver_mask == 0 {
            VMXNET3_DEFAULT_VER_MASK
        } else {
            ver_mask
        };
        m.snap.mac = if mac == [0u8; 6] {
            VMXNET3_DEFAULT_MAC
        } else {
            mac
        };
        m.snap.link_up = link_up;
        m.snap.speed_mbps = if speed_mbps == 0 {
            VMXNET3_SPEED_10GBE_MBPS
        } else {
            speed_mbps
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            VMXNET3_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `vmxnet3` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_vmxnet3()
    }

    /// Samples live MAC and `(link_up, speed_mbps)` via registered `vmxnet3` hardware hooks when
    /// available, increments `info_queries` in `SeqLock`, and returns the 24-byte `Vmxnet3InfoWire`.
    pub fn query_nic_info_raw(&self) -> Vmxnet3InfoWire {
        let hooks = if HAS_PCI_VMXNET3_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VMXNET3_HW_HOOKS.read()
        } else {
            Vmxnet3HwHooks::empty()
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
        let ver_mask = m.ver_mask;
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        Vmxnet3InfoWire::new(
            VMXNET3_VENDOR_ID,
            VMXNET3_DEVICE_ID,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            snap.speed_mbps,
            ver_mask,
            snap.mac,
            u8::from(snap.link_up),
        )
    }

    /// Validates an untagged IEEE 802.3 Ethernet II frame (`(14..=1518).contains(&frame.len())`,
    /// else `Errno::Einval`), invokes `Vmxnet3HwTxProbeFn` when registered, increments `tx_probes`
    /// and `tx_bytes` in `SeqLock`, and returns `Ok(frame.len())`.
    pub fn transmit_eth_frame_raw(&self, frame: &[u8]) -> BsdResult<usize> {
        if !(VMXNET3_ETH_MIN_FRAME_LEN..=VMXNET3_ETH_MAX_FRAME_LEN).contains(&frame.len()) {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_VMXNET3_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VMXNET3_HW_HOOKS.read()
        } else {
            Vmxnet3HwHooks::empty()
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

    /// Formats the human-readable `"VMwareVmxnet3 15ad:07b0 ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/vmxnet0`.
    pub fn format_status_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "VMwareVmxnet3 15ad:07b0 hw_pci={} vtd_domain={} iova=0x{:x} speed_mbps={} link_up={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} tx_probes={} tx_bytes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            VMXNET3_DMA_IOVA_BASE,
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

    /// Copies up to `dst.len()` bytes of the human-readable `"VMwareVmxnet3 15ad:07b0 ...\n"`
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

    /// Handles Darwin `/dev/vmxnet0` `ioctl` commands:
    /// - `VMXNET3_IOC_GET_INFO` (`0x4018_5601`)
    /// - `VMXNET3_IOC_TX_PROBE` (`0xC008_5602`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VMXNET3_IOC_GET_INFO => {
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
            VMXNET3_IOC_TX_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VMXNET3_TX_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = Vmxnet3TxProbeWire::decode(&raw).ok_or(Errno::Einval)?;
                let frame_len = usize::try_from(req.frame_len).map_err(|_| Errno::Einval)?;
                let src_mac = self.meta.read().snap.mac;
                let mut frame_buf = [0u8; VMXNET3_ETH_MAX_FRAME_LEN];
                let frame = fill_vmxnet3_probe_frame(src_mac, frame_len, &mut frame_buf)
                    .ok_or(Errno::Einval)?;
                self.transmit_eth_frame_raw(frame)?;
                let tx_pkts = self
                    .telemetry_snapshot()
                    .tx_probes
                    .min(u64::from(u32::MAX)) as u32;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/vmxnet0`.
    #[inline]
    pub fn ioctl_dev_vmxnet0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciVmxnet3BsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_vmxnet3() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 215]` (`kern.pci_vmxnet3_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> speed_mbps=<n> link_up=<0|1> mac=<xx:xx:xx:xx:xx:xx> info_queries=<n> tx_probes=<n> tx_bytes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_vmxnet3();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
