#![forbid(unsafe_code)]

//! Stage M124 (`v23.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/ohci0` Apple KeyLargo /
//! Intrepid USB 1.1 OHCI Introspection & Control Transfer Character Device Subsystem (`106b:003f`,
//! Intel VT-d Domain `25`, `IOVA = 0x4200_0000`), Hardware Frame-Number / Root-Hub Port-Status /
//! EP0 `GET_DESCRIPTOR(DEVICE)` Bridge Hooks, Human-Readable Topology `read`/`pread` Snapshot,
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 205]` `kern.pci_ohci_usb_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_ohci_consts::*;
use crate::proc::BsdProcess;

/// Hardware OHCI 16-bit SOF frame number (`HcFmNumber & 0xFFFF` / `HccaFrameNumber`) callback
/// registered by `ohci_boot.rs`.
pub type OhciHwFrameNumFn = fn() -> Option<u16>;

/// Hardware OHCI root-hub `HcRhPortStatus[port_idx]` probe callback registered by `ohci_boot.rs`.
pub type OhciHwPortStatusFn = fn(u8) -> Option<u32>;

/// Hardware OHCI EP0 Bus-Master Control-Transfer `GET_DESCRIPTOR(DEVICE, 18B)` callback
/// registered by `ohci_boot.rs`.
pub type OhciHwGetDevDescFn = fn(u8) -> Option<[u8; OHCI_USB_DEV_DESC_LEN]>;

#[derive(Clone, Copy)]
struct OhciHwHooks {
    frame_fn: Option<OhciHwFrameNumFn>,
    port_fn: Option<OhciHwPortStatusFn>,
    desc_fn: Option<OhciHwGetDevDescFn>,
}

impl OhciHwHooks {
    const fn empty() -> Self {
        Self {
            frame_fn: None,
            port_fn: None,
            desc_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.frame_fn.is_some() || self.port_fn.is_some() || self.desc_fn.is_some()
    }
}

static HAS_PCI_OHCI_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_OHCI_HW_HOOKS: IrqRwLock<OhciHwHooks> =
    IrqRwLock::new(OhciHwHooks::empty());

/// Global static `/dev/ohci0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_OHCI: PciOhciSubsystem = PciOhciSubsystem::new();

/// Registers live PCIe `106b:003f` (`pci-ohci`) frame-number, root-hub port-status, and VT-d
/// Bus-Master EP0 `GET_DESCRIPTOR(DEVICE)` bridge callbacks from `ohci_boot.rs`.
pub fn register_pci_ohci_hw_hooks(
    frame_fn: Option<OhciHwFrameNumFn>,
    port_fn: Option<OhciHwPortStatusFn>,
    desc_fn: Option<OhciHwGetDevDescFn>,
) {
    let hooks = OhciHwHooks {
        frame_fn,
        port_fn,
        desc_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_OHCI_HW_HOOKS.write() = hooks;
    HAS_PCI_OHCI_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `pci-ohci` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_ohci() -> bool {
    HAS_PCI_OHCI_HW_HOOKS.load(Ordering::Acquire)
}

struct PciOhciMeta {
    hw_attached: bool,
    fallback_frame_counter: u64,
    snap: PciOhciBsdTelemetrySnapshot,
}

impl PciOhciMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            fallback_frame_counter: 0,
            snap: PciOhciBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciOhciBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/ohci0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live OHCI BAR0 & Bus-Master ED/TD DMA bridge hooks, deterministic USB 1.1
/// Apple root-hub fallback, and lock-free `SeqLock<PciOhciBsdTelemetrySnapshot>` telemetry.
pub struct PciOhciSubsystem {
    telemetry_seqlock: SeqLock<PciOhciBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciOhciMeta>,
}

impl Default for PciOhciSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciOhciSubsystem {
    /// Const-constructible `/dev/ohci0` subsystem initialized to Apple `106b:003f`, OHCI `0x10`,
    /// `3` downstream ports (`connected_mask = 0x01`), and Intel VT-d Domain `25`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciOhciBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciOhciMeta::new()),
        }
    }

    /// Synchronizes PCIe `106b:003f` (`pci-ohci`) controller presence, `HcRevision` byte,
    /// root-hub downstream port count (`NDP`), connected port bitmask, and VT-d IOMMU domain (`25`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        revision: u8,
        num_ports: u8,
        connected_mask: u8,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_ohci();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.revision = if revision == 0 { OHCI_REV_1_0 } else { revision };
        m.snap.num_ports = if num_ports == 0 {
            OHCI_DEFAULT_NUM_PORTS
        } else {
            num_ports
        };
        m.snap.connected_mask = connected_mask;
        m.snap.vtd_domain = if vtd_domain == 0 {
            OHCI_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `pci-ohci` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_ohci()
    }

    /// Samples hardware frame number via `OhciHwFrameNumFn` when registered (else monotonic
    /// counter `& 0xFFFF`), increments `frame_queries` in `SeqLock`, and returns `OhciHcInfoWire`.
    pub fn query_hc_info_raw(&self) -> OhciHcInfoWire {
        let hooks = if HAS_PCI_OHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_OHCI_HW_HOOKS.read()
        } else {
            OhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_frame = hooks.frame_fn.and_then(|f| f());

        let mut m = self.meta.write();
        m.fallback_frame_counter = m.fallback_frame_counter.wrapping_add(1);
        let frame_number = hw_frame.unwrap_or((m.fallback_frame_counter & 0xFFFF) as u16);
        m.snap.frame_queries = m.snap.frame_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        OhciHcInfoWire::new(
            OHCI_APPLE_VENDOR_ID,
            OHCI_APPLE_DEVICE_ID,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            snap.revision,
            snap.num_ports,
            snap.connected_mask,
            frame_number,
        )
    }

    /// Queries root-hub `HcRhPortStatus[port_idx]` (`Einval` when `port_idx >= num_ports`),
    /// delegating to `OhciHwPortStatusFn` when registered (else `0x0103` powered+connected on
    /// port `0`, `0x0100` powered on others) and incrementing `port_probes` in `SeqLock`.
    pub fn query_port_status_raw(&self, port_idx: u8) -> BsdResult<u32> {
        let num_ports = self.meta.read().snap.num_ports;
        if port_idx >= num_ports {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_OHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_OHCI_HW_HOOKS.read()
        } else {
            OhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let fallback_st = if port_idx == 0 {
            OHCI_RH_PORT_POWERED_CONNECTED
        } else {
            OHCI_RH_PORT_POWERED
        };
        let st = hooks
            .port_fn
            .and_then(|f| f(port_idx))
            .unwrap_or(fallback_st);

        let mut m = self.meta.write();
        if port_idx >= m.snap.num_ports {
            return Err(Errno::Einval);
        }
        m.snap.port_probes = m.snap.port_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(st)
    }

    /// Executes an 18-byte USB 1.1 `GET_DESCRIPTOR(DEVICE)` request on `port_idx` (`Einval` when
    /// `port_idx >= num_ports`), delegating to `OhciHwGetDevDescFn` when registered (falling back
    /// to standard Apple `0x05AC` USB 1.1 Device Descriptor `OHCI_FALLBACK_APPLE_DEV_DESC`) and
    /// incrementing `desc_xfers` in `SeqLock`.
    pub fn get_device_descriptor_raw(
        &self,
        port_idx: u8,
    ) -> BsdResult<[u8; OHCI_USB_DEV_DESC_LEN]> {
        let num_ports = self.meta.read().snap.num_ports;
        if port_idx >= num_ports {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_OHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_OHCI_HW_HOOKS.read()
        } else {
            OhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let desc = hooks
            .desc_fn
            .and_then(|f| f(port_idx))
            .unwrap_or(OHCI_FALLBACK_APPLE_DEV_DESC);

        let mut m = self.meta.write();
        if port_idx >= m.snap.num_ports {
            return Err(Errno::Einval);
        }
        m.snap.desc_xfers = m.snap.desc_xfers.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(desc)
    }

    /// Formats the human-readable `"AppleUSBOHCI 106b:003f ...\n"` topology snapshot served by
    /// `read` and `pread` on `/dev/ohci0`.
    pub fn format_topology_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "AppleUSBOHCI 106b:003f hw_pci={} vtd_domain={} iova=0x{:x} rev=0x{:02x} ports={} connected_mask=0x{:x} frame_queries={} port_probes={} desc_xfers={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            OHCI_DMA_IOVA_BASE,
            snap.revision,
            snap.num_ports,
            snap.connected_mask,
            snap.frame_queries,
            snap.port_probes,
            snap.desc_xfers,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"AppleUSBOHCI 106b:003f ...\n"`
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

    /// Handles Darwin `/dev/ohci0` `ioctl` commands:
    /// - `OHCI_IOC_GET_HC_INFO` (`0x4010_4F01`)
    /// - `OHCI_IOC_PORT_STATUS` (`0xC008_4F02`)
    /// - `OHCI_IOC_GET_DEV_DESC` (`0xC018_4F03`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            OHCI_IOC_GET_HC_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.query_hc_info_raw().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            OHCI_IOC_PORT_STATUS => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, OHCI_PORT_STATUS_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = OhciPortStatusWire::decode(&raw).ok_or(Errno::Einval)?;
                let port_idx = u8::try_from(req.port_index).map_err(|_| Errno::Einval)?;
                req.status = self.query_port_status_raw(port_idx)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            OHCI_IOC_GET_DEV_DESC => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, OHCI_DEV_DESC_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = OhciDevDescWire::decode(&raw).ok_or(Errno::Einval)?;
                let port_idx = u8::try_from(req.port_index).map_err(|_| Errno::Einval)?;
                req.desc = self.get_device_descriptor_raw(port_idx)?;
                req.status = OHCI_CC_NOERROR;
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

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/ohci0`.
    #[inline]
    pub fn ioctl_dev_ohci0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciOhciBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_ohci() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 205]` (`kern.pci_ohci_usb_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> rev=0x<hex> ports=<n> connected_mask=0x<hex> frame_queries=<n> port_probes=<n> desc_xfers=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_ohci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
