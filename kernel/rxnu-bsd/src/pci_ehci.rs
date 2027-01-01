#![forbid(unsafe_code)]

//! Stage M129 (`v24.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/ehci0` Intel ICH9 USB 2.0
//! High-Speed (`480 Mb/s`) EHCI Introspection & Async Control Transfer Character Device Subsystem
//! (`8086:293a`, Intel VT-d Domain `26`, `IOVA = 0x4300_0000`), Hardware Microframe-Index /
//! Root-Hub `PORTSC` / Async Schedule QH+qTD EP0 `GET_DESCRIPTOR(DEVICE)` Bridge Hooks,
//! Human-Readable Topology `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 210]` `kern.pci_ehci_usb2_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_ehci_consts::*;
use crate::proc::BsdProcess;

/// Hardware EHCI 14-bit `125 us` microframe index (`FRINDEX & 0x3FFF`) callback
/// registered by `ehci_boot.rs`.
pub type EhciHwUframeFn = fn() -> Option<u16>;

/// Hardware EHCI root-hub `PORTSC[port_idx]` probe callback registered by `ehci_boot.rs`.
pub type EhciHwPortStatusFn = fn(u8) -> Option<u32>;

/// Hardware EHCI Async-Schedule QH+qTD EP0 Bus-Master Control-Transfer `GET_DESCRIPTOR(DEVICE, 18B)`
/// callback registered by `ehci_boot.rs`.
pub type EhciHwGetDevDescFn = fn(u8) -> Option<[u8; EHCI_USB2_DEV_DESC_LEN]>;

#[derive(Clone, Copy)]
struct EhciHwHooks {
    uframe_fn: Option<EhciHwUframeFn>,
    port_fn: Option<EhciHwPortStatusFn>,
    desc_fn: Option<EhciHwGetDevDescFn>,
}

impl EhciHwHooks {
    const fn empty() -> Self {
        Self {
            uframe_fn: None,
            port_fn: None,
            desc_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.uframe_fn.is_some() || self.port_fn.is_some() || self.desc_fn.is_some()
    }
}

static HAS_PCI_EHCI_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_EHCI_HW_HOOKS: IrqRwLock<EhciHwHooks> =
    IrqRwLock::new(EhciHwHooks::empty());

/// Global static `/dev/ehci0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_EHCI: PciEhciSubsystem = PciEhciSubsystem::new();

/// Registers live PCIe `8086:293a` (`ich9-usb-ehci1`) microframe-index, root-hub `PORTSC`, and
/// VT-d Bus-Master Async-Schedule QH+qTD EP0 `GET_DESCRIPTOR(DEVICE)` bridge callbacks from `ehci_boot.rs`.
pub fn register_pci_ehci_hw_hooks(
    uframe_fn: Option<EhciHwUframeFn>,
    port_fn: Option<EhciHwPortStatusFn>,
    desc_fn: Option<EhciHwGetDevDescFn>,
) {
    let hooks = EhciHwHooks {
        uframe_fn,
        port_fn,
        desc_fn,
    };
    let present = hooks.is_present();
    *GLOBAL_PCI_EHCI_HW_HOOKS.write() = hooks;
    HAS_PCI_EHCI_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `ich9-usb-ehci1` hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_ehci() -> bool {
    HAS_PCI_EHCI_HW_HOOKS.load(Ordering::Acquire)
}

struct PciEhciMeta {
    hw_attached: bool,
    fallback_uframe_counter: u64,
    snap: PciEhciBsdTelemetrySnapshot,
}

impl PciEhciMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            fallback_uframe_counter: 0,
            snap: PciEhciBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciEhciBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/ehci0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live EHCI BAR0 & Bus-Master Async QH+qTD DMA bridge hooks, deterministic
/// USB 2.0 High-Speed root-hub fallback, and lock-free `SeqLock<PciEhciBsdTelemetrySnapshot>` telemetry.
pub struct PciEhciSubsystem {
    telemetry_seqlock: SeqLock<PciEhciBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciEhciMeta>,
}

impl Default for PciEhciSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciEhciSubsystem {
    /// Const-constructible `/dev/ehci0` subsystem initialized to Intel ICH9 `8086:293a`,
    /// EHCI `0x0100`, `6` downstream ports (`connected_mask = 0x01`), and Intel VT-d Domain `26`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciEhciBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciEhciMeta::new()),
        }
    }

    /// Synchronizes PCIe `8086:293a` (`ich9-usb-ehci1`) controller presence, `HCIVERSION` word,
    /// root-hub downstream port count (`N_PORTS`), connected port bitmask, and VT-d IOMMU domain (`26`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        hci_version: u16,
        num_ports: u8,
        connected_mask: u8,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_ehci();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.hci_version = if hci_version == 0 {
            EHCI_SPEC_VERSION_1_0
        } else {
            hci_version
        };
        m.snap.num_ports = if num_ports == 0 {
            EHCI_DEFAULT_NUM_PORTS
        } else {
            num_ports
        };
        m.snap.connected_mask = connected_mask;
        m.snap.vtd_domain = if vtd_domain == 0 {
            EHCI_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `ich9-usb-ehci1` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_ehci()
    }

    /// Samples hardware microframe index via `EhciHwUframeFn` when registered (else monotonic
    /// counter `& 0x3FFF`), increments `uframe_queries` in `SeqLock`, and returns `EhciHcInfoWire`.
    pub fn query_hc_info_raw(&self) -> EhciHcInfoWire {
        let hooks = if HAS_PCI_EHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EHCI_HW_HOOKS.read()
        } else {
            EhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_uframe = hooks.uframe_fn.and_then(|f| f());

        let mut m = self.meta.write();
        m.fallback_uframe_counter = m.fallback_uframe_counter.wrapping_add(1);
        let uframe_index = hw_uframe.unwrap_or((m.fallback_uframe_counter & 0x3FFF) as u16);
        m.snap.uframe_queries = m.snap.uframe_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        EhciHcInfoWire::new(
            EHCI_INTEL_VENDOR_ID,
            EHCI_ICH9_DEVICE_ID,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            snap.hci_version,
            snap.num_ports,
            snap.connected_mask,
            uframe_index,
        )
    }

    /// Queries root-hub `PORTSC[port_idx]` (`Einval` when `port_idx >= num_ports`),
    /// delegating to `EhciHwPortStatusFn` when registered (else `0x1005` powered+enabled+connected
    /// on connected ports, `0x1000` powered on others) and incrementing `port_probes` in `SeqLock`.
    pub fn query_port_status_raw(&self, port_idx: u8) -> BsdResult<u32> {
        let (num_ports, connected_mask) = {
            let m = self.meta.read();
            (m.snap.num_ports, m.snap.connected_mask)
        };
        if port_idx >= num_ports {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_EHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EHCI_HW_HOOKS.read()
        } else {
            EhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let bit = 1u8.checked_shl(u32::from(port_idx)).unwrap_or(0);
        let fallback_st = if (connected_mask & bit) != 0 || (connected_mask == 0 && port_idx == 0) {
            EHCI_PORTSC_POWERED_ENABLED_CONNECTED
        } else {
            EHCI_PORTSC_POWERED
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

    /// Executes an 18-byte USB 2.0 High-Speed Async-Schedule `GET_DESCRIPTOR(DEVICE)` request on
    /// `port_idx` (`Einval` when `port_idx >= num_ports`), delegating to `EhciHwGetDevDescFn` when
    /// registered (falling back to standard USB 2.0 High-Speed Device Descriptor
    /// `EHCI_FALLBACK_USB2_DEV_DESC`) and incrementing `async_desc_xfers` in `SeqLock`.
    pub fn get_device_descriptor_raw(
        &self,
        port_idx: u8,
    ) -> BsdResult<[u8; EHCI_USB2_DEV_DESC_LEN]> {
        let num_ports = self.meta.read().snap.num_ports;
        if port_idx >= num_ports {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_EHCI_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_EHCI_HW_HOOKS.read()
        } else {
            EhciHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let desc = hooks
            .desc_fn
            .and_then(|f| f(port_idx))
            .unwrap_or(EHCI_FALLBACK_USB2_DEV_DESC);

        let mut m = self.meta.write();
        if port_idx >= m.snap.num_ports {
            return Err(Errno::Einval);
        }
        m.snap.async_desc_xfers = m.snap.async_desc_xfers.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(desc)
    }

    /// Formats the human-readable `"AppleUSBEHCI 8086:293a ...\n"` topology snapshot served by
    /// `read` and `pread` on `/dev/ehci0`.
    pub fn format_topology_snapshot(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "AppleUSBEHCI 8086:293a hw_pci={} vtd_domain={} iova=0x{:x} hci_ver=0x{:04x} ports={} connected_mask=0x{:x} uframe_queries={} port_probes={} async_desc_xfers={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            EHCI_DMA_IOVA_BASE,
            snap.hci_version,
            snap.num_ports,
            snap.connected_mask,
            snap.uframe_queries,
            snap.port_probes,
            snap.async_desc_xfers,
        )
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"AppleUSBEHCI 8086:293a ...\n"`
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

}

#[path = "pci_ehci_ioctl_p65.rs"]
mod pci_ehci_ioctl_p65;
