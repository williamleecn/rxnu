#![forbid(unsafe_code)]

//! Stage M149 (`v28.4.0`) — BSD `/dev/ehci1` Intel ICH9 Secondary USB 2.0 High-Speed (`480 Mb/s`)
//! EHCI Controller `ich9-usb-ehci2` (`8086:293c`, Intel VT-d Domain `30`, `IOVA = 0x4700_0000`)
//! Periodic Schedule & HID Topology Introspection Character Device `ioctl` Constants
//! (`0x4014_4501`, `0xC008_4502`), `Ehci2InfoWire` (`20B`) & `Ehci2PeriodicPollWire` (`8B`)
//! Codecs, and `sysctl kern.pci_ehci2_usb2_summary` (`[1, 230]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Intel ICH9 secondary USB 2.0 EHCI controller `/dev/ehci1`.
pub const DEV_EHCI1_PATH: &str = "/dev/ehci1";

/// `sysctl` MIB leaf OID for `kern.pci_ehci2_usb2_summary` (`[CTL_KERN = 1, 230]`).
pub const KERN_PCI_EHCI2_USB2_SUMMARY_OID: i32 = 230;
pub const CTL_KERN_PCI_EHCI2_USB2_SUMMARY: i32 = KERN_PCI_EHCI2_USB2_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`30`) and Bus-Master DMA IOVA base (`0x4700_0000`) for `ich9-usb-ehci2`.
pub const EHCI2_VTD_DOMAIN_ID: u16 = 30;
pub const EHCI2_DMA_IOVA_BASE: u64 = 0x4700_0000;

/// Intel ICH9 Secondary USB 2.0 EHCI (`ich9-usb-ehci2`) PCI Vendor/Device IDs (`8086:293c`).
pub const EHCI2_VENDOR_ID: u16 = 0x8086;
pub const EHCI2_DEVICE_ID: u16 = 0x293C;

/// Default EHCI 1.0 `HCIVERSION` (`0x0100`), root-hub port count (`6`), connected bitmask, and
/// `1024`-entry (`4 KiB`) Periodic Frame List slot count.
pub const EHCI2_DEFAULT_HCI_VERSION: u16 = 0x0100;
pub const EHCI2_DEFAULT_PORTS: u8 = 6;
pub const EHCI2_DEFAULT_CONNECTED_MASK: u32 = 0x0000_0001;
pub const EHCI2_PERIODIC_SLOTS: u32 = 1024;

/// Fixed wire payload byte lengths for `/dev/ehci1` Darwin `ioctl` commands.
pub const EHCI2_INFO_WIRE_LEN: usize = 20;
pub const EHCI2_PERIODIC_POLL_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('E', 1, Ehci2InfoWire)` (`20` bytes): queries Intel ICH9 `ich9-usb-ehci2`
/// secondary EHCI controller capabilities, root-hub HID topology, and periodic frame list geometry.
pub const EHCI2_IOC_GET_INFO: u64 = 0x4014_4501;

/// Darwin `ioctl` `_IOWR('E', 2, Ehci2PeriodicPollWire)` (`8` bytes): polls the `1024`-slot
/// Periodic Frame List & downstream HID port connection bitmask across `requested_frames` (`1..=1024`).
pub const EHCI2_IOC_POLL_PERIODIC: u64 = 0xC008_4502;

/// 20-byte wire payload returned by `ioctl(fd, EHCI2_IOC_GET_INFO, &mut info)` (`0x4014_4501`):
/// - `[0..2]`   `vendor_id: u16`       (little-endian PCI vendor ID, `0x8086` Intel)
/// - `[2..4]`   `device_id: u16`       (little-endian PCI device ID, `0x293C` ICH9 `ich9-usb-ehci2`)
/// - `[4..6]`   `vtd_domain: u16`      (little-endian Intel VT-d domain ID, `30`)
/// - `[6..8]`   `hci_version: u16`     (little-endian EHCI `HCIVERSION`, `0x0100` for EHCI 1.0)
/// - `[8]`      `num_ports: u8`        (downstream root-hub port count `HCSPARAMS.N_PORTS`, `6`)
/// - `[9]`      `hw_online: u8`        (PCIe hardware presence `0` or `1`)
/// - `[10..12]` `pad: u16`             (reserved alignment word, `0`)
/// - `[12..16]` `connected_mask: u32`  (little-endian bitmask of connected downstream root-hub ports)
/// - `[16..20]` `periodic_frames: u32` (little-endian periodic schedule frame list slots, `1024`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ehci2InfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hci_version: u16,
    pub num_ports: u8,
    pub hw_online: u8,
    pub pad: u16,
    pub connected_mask: u32,
    pub periodic_frames: u32,
}

impl Ehci2InfoWire {
    pub const SIZE: usize = EHCI2_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hci_version: 0,
            num_ports: 0,
            hw_online: 0,
            pad: 0,
            connected_mask: 0,
            periodic_frames: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        hci_version: u16,
        num_ports: u8,
        hw_online: u8,
        connected_mask: u32,
        periodic_frames: u32,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hci_version,
            num_ports,
            hw_online,
            pad: 0,
            connected_mask,
            periodic_frames,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EHCI2_INFO_WIRE_LEN] {
        let mut out = [0u8; EHCI2_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hci_version.to_le_bytes());
        out[8] = self.num_ports;
        out[9] = self.hw_online;
        out[10..12].copy_from_slice(&self.pad.to_le_bytes());
        out[12..16].copy_from_slice(&self.connected_mask.to_le_bytes());
        out[16..20].copy_from_slice(&self.periodic_frames.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EHCI2_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            hci_version: u16::from_le_bytes([raw[6], raw[7]]),
            num_ports: raw[8],
            hw_online: raw[9],
            pad: u16::from_le_bytes([raw[10], raw[11]]),
            connected_mask: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            periodic_frames: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, EHCI2_IOC_POLL_PERIODIC, &mut req)` (`0xC008_4502`):
/// - `[0..4]` `requested_frames: u32`   (little-endian periodic schedule frames to poll, `1..=1024`)
/// - `[4..8]` `out_connected_mask: u32` (little-endian sampled root-hub HID connected port bitmask)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ehci2PeriodicPollWire {
    pub requested_frames: u32,
    pub out_connected_mask: u32,
}

impl Ehci2PeriodicPollWire {
    pub const SIZE: usize = EHCI2_PERIODIC_POLL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            requested_frames: 0,
            out_connected_mask: 0,
        }
    }

    #[inline]
    pub const fn new(requested_frames: u32, out_connected_mask: u32) -> Self {
        Self {
            requested_frames,
            out_connected_mask,
        }
    }

    #[inline]
    pub const fn new_req(requested_frames: u32) -> Self {
        Self {
            requested_frames,
            out_connected_mask: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EHCI2_PERIODIC_POLL_WIRE_LEN] {
        let mut out = [0u8; EHCI2_PERIODIC_POLL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.requested_frames.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_connected_mask.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EHCI2_PERIODIC_POLL_WIRE_LEN {
            return None;
        }
        let requested_frames = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let out_connected_mask = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self {
            requested_frames,
            out_connected_mask,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 230]`
/// (`kern.pci_ehci2_usb2_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciEhci2BsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub hci_version: u16,
    pub num_ports: u8,
    pub connected_mask: u32,
    pub info_queries: u64,
    pub periodic_polls: u64,
}

impl Default for PciEhci2BsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciEhci2BsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: EHCI2_VTD_DOMAIN_ID,
            hci_version: EHCI2_DEFAULT_HCI_VERSION,
            num_ports: EHCI2_DEFAULT_PORTS,
            connected_mask: EHCI2_DEFAULT_CONNECTED_MASK,
            info_queries: 0,
            periodic_polls: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} hci=0x{:04x} ports={} connected=0x{:x} info_queries={} periodic_polls={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.hci_version,
            self.num_ports,
            self.connected_mask,
            self.info_queries,
            self.periodic_polls,
            seqlock_seq,
        )
    }
}
