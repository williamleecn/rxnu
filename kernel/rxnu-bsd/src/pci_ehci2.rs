#![forbid(unsafe_code)]

//! Stage M149 (`v28.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/ehci1` Intel ICH9 Secondary
//! USB 2.0 High-Speed (`480 Mb/s`) EHCI Periodic Schedule & HID Topology Introspection Character
//! Device Subsystem (`ich9-usb-ehci2`, `8086:293c`, Intel VT-d Domain `30`, `IOVA = 0x4700_0000`),
//! Hardware Root-Hub Ports & Periodic Schedule DMA Poll Bridge Hooks, Human-Readable Topology
//! `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 230]`
//! `kern.pci_ehci2_usb2_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_ehci2_consts::*;
use crate::proc::BsdProcess;

/// Hardware secondary EHCI (`ich9-usb-ehci2`) `(hci_version, num_ports, connected_mask)` query
/// callback registered by `ehci2_boot.rs`.
pub type Ehci2HwPortsFn = fn() -> Option<(u16, u8, u32)>;

/// Hardware secondary EHCI (`ich9-usb-ehci2`) `1024`-slot Periodic Frame List & HID port topology
/// DMA poll callback returning `Some(connected_mask)` registered by `ehci2_boot.rs`.
pub type Ehci2HwPollFn = fn() -> Option<u32>;

#[derive(Clone, Copy)]
struct Ehci2HwHooks {
    ports_fn: Option<Ehci2HwPortsFn>,
    poll_fn: Option<Ehci2HwPollFn>,
}

impl Ehci2HwHooks {
    const fn empty() -> Self {
        Self {
            ports_fn: None,
            poll_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.ports_fn.is_some() || self.poll_fn.is_some()
    }
}

static HAS_PCI_EHCI2_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_EHCI2_HW_HOOKS: IrqRwLock<Ehci2HwHooks> =
    IrqRwLock::new(Ehci2HwHooks::empty());

/// Global static `/dev/ehci1` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_EHCI2: PciEhci2Subsystem = PciEhci2Subsystem::new();

/// Registers live PCIe `8086:293c` (`ich9-usb-ehci2`) root-hub capabilities/ports and VT-d
/// Bus-Master Periodic Frame List DMA poll bridge callbacks from `ehci2_boot.rs`.
pub fn register_pci_ehci2_hw_hooks(
    ports_fn: Option<Ehci2HwPortsFn>,
    poll_fn: Option<Ehci2HwPollFn>,
) {
    let hooks = Ehci2HwHooks { ports_fn, poll_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_EHCI2_HW_HOOKS.write() = hooks;
    HAS_PCI_EHCI2_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `ich9-usb-ehci2` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_ehci2() -> bool {
    HAS_PCI_EHCI2_HW_HOOKS.load(Ordering::Acquire)
}

struct PciEhci2Meta {
    hw_attached: bool,
    snap: PciEhci2BsdTelemetrySnapshot,
}

impl PciEhci2Meta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            snap: PciEhci2BsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciEhci2BsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/ehci1` character device subsystem backed by `IrqRwLock` writer
/// serialization, live `ich9-usb-ehci2` BAR0 & Bus-Master Periodic Schedule DMA bridge hooks,
/// deterministic USB 2.0 High-Speed root-hub fallback, and lock-free
/// `SeqLock<PciEhci2BsdTelemetrySnapshot>` telemetry.
pub struct PciEhci2Subsystem {
    telemetry_seqlock: SeqLock<PciEhci2BsdTelemetrySnapshot>,
    meta: IrqRwLock<PciEhci2Meta>,
}

impl Default for PciEhci2Subsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciEhci2Subsystem {
    /// Const-constructible `/dev/ehci1` subsystem initialized to Intel ICH9 `8086:293c`,
    /// EHCI `0x0100`, `6` downstream ports (`connected_mask = 0x1`), `1024` periodic slots,
    /// and Intel VT-d Domain `30`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciEhci2BsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciEhci2Meta::new()),
        }
    }

    /// Synchronizes PCIe `8086:293c` (`ich9-usb-ehci2`) controller presence, `HCIVERSION` word,
    /// root-hub downstream port count (`N_PORTS`), connected port bitmask, and VT-d IOMMU domain (`30`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        hci_version: u16,
        num_ports: u8,
        connected_mask: u32,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_ehci2();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.hci_version = if hci_version == 0 {
            EHCI2_DEFAULT_HCI_VERSION
        } else {
            hci_version
        };
        m.snap.num_ports = if num_ports == 0 {
            EHCI2_DEFAULT_PORTS
        } else {
            num_ports
        };
        m.snap.connected_mask = connected_mask;
        m.snap.vtd_domain = if vtd_domain == 0 {
            EHCI2_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `ich9-usb-ehci2` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_ehci2()
    }

    /// Samples `(hci_version, num_ports, connected_mask)` via `Ehci2HwPortsFn` when registered,
    /// increments `info_queries` in `SeqLock`, and returns the 20-byte `Ehci2InfoWire`.
    pub fn query_controller_info_raw(&self) -> Ehci2InfoWire {
        let hooks = if HAS_PCI_EHCI2_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EHCI2_HW_HOOKS.read()
        } else {
            Ehci2HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_ports = hooks.ports_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((hci_version, num_ports, connected_mask)) = hw_ports {
            if hci_version != 0 {
                m.snap.hci_version = hci_version;
            }
            if num_ports != 0 {
                m.snap.num_ports = num_ports;
            }
            m.snap.connected_mask = connected_mask;
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        Ehci2InfoWire::new(
            EHCI2_VENDOR_ID,
            EHCI2_DEVICE_ID,
            snap.vtd_domain,
            snap.hci_version,
            snap.num_ports,
            u8::from(snap.hw_pci),
            snap.connected_mask,
            EHCI2_PERIODIC_SLOTS,
        )
    }

    /// Polls the `1024`-slot EHCI Periodic Frame List & HID port topology across `requested_frames`
    /// (`Errno::Einval` if `requested_frames == 0 || requested_frames > 1024`), delegating to
    /// `Ehci2HwPollFn` when registered, incrementing `periodic_polls` in `SeqLock`, and returning
    /// `Ok(connected_mask)`.
    pub fn poll_periodic_hid_raw(&self, requested_frames: u32) -> BsdResult<u32> {
        if requested_frames == 0 || requested_frames > EHCI2_PERIODIC_SLOTS {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_EHCI2_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EHCI2_HW_HOOKS.read()
        } else {
            Ehci2HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_mask = hooks.poll_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some(mask) = hw_mask {
            m.snap.connected_mask = mask;
        }
        m.snap.periodic_polls = m.snap.periodic_polls.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(snap.connected_mask)
    }

    /// Formats the human-readable `"AppleUSBEHCI2 8086:293c ...\n"` topology snapshot served by
    /// `read` and `pread` on `/dev/ehci1`.
    pub fn format_topology_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "AppleUSBEHCI2 8086:293c hw_pci={} vtd_domain={} iova=0x{:x} hci=0x{:04x} ports={} connected=0x{:x} periodic_frames={} info_queries={} periodic_polls={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            EHCI2_DMA_IOVA_BASE,
            snap.hci_version,
            snap.num_ports,
            snap.connected_mask,
            EHCI2_PERIODIC_SLOTS,
            snap.info_queries,
            snap.periodic_polls,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"AppleUSBEHCI2 8086:293c ...\n"`
    /// topology snapshot starting at byte `offset` (`Ok(0)` at/past EOF or when `dst.is_empty()`).
    pub fn read_topology_bytes(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let topo = self.format_topology_snapshot();
        let bytes = topo.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// VFS `read_at` alias delegating directly to `read_topology_bytes`.
    #[inline]
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        self.read_topology_bytes(offset, dst)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_topology_snapshot().len(), false)
    }

    /// Handles Darwin `/dev/ehci1` `ioctl` commands:
    /// - `EHCI2_IOC_GET_INFO` (`0x4014_4501`)
    /// - `EHCI2_IOC_POLL_PERIODIC` (`0xC008_4502`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            EHCI2_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_controller_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            EHCI2_IOC_POLL_PERIODIC => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EHCI2_PERIODIC_POLL_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = Ehci2PeriodicPollWire::decode(&raw).ok_or(Errno::Einval)?;
                req.out_connected_mask = self.poll_periodic_hid_raw(req.requested_frames)?;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/ehci1`.
    #[inline]
    pub fn ioctl_dev_ehci1(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `ehci2` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_ehci2(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciEhci2BsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_ehci2() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 230]` (`kern.pci_ehci2_usb2_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> hci=0x<04x> ports=<n> connected=0x<x> info_queries=<n> periodic_polls=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_ehci2();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
