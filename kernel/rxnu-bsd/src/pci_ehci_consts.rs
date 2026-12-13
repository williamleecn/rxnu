#![forbid(unsafe_code)]

//! Stage M129 (`v24.4.0`) — BSD `/dev/ehci0` Intel ICH9 USB 2.0 High-Speed (`480 Mb/s`) EHCI
//! Controller (`8086:293a`, Intel VT-d Domain `26`, `IOVA = 0x4300_0000`) Character Device `ioctl`
//! Constants (`0x4010_4501`..`0xC018_4503`), `EhciHcInfoWire` (`16B`), `EhciPortStatusWire` (`8B`),
//! & `EhciDevDescWire` (`24B`) Codecs, Standard `18B` USB 2.0 High-Speed Device Descriptor Fallback,
//! and `sysctl kern.pci_ehci_usb2_summary` (`[1, 210]`) Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Intel ICH9 USB 2.0 EHCI host controller `/dev/ehci0`.
pub const DEV_EHCI0_PATH: &str = "/dev/ehci0";

/// `sysctl` MIB leaf OID for `kern.pci_ehci_usb2_summary` (`[CTL_KERN = 1, 210]`).
pub const KERN_PCI_EHCI_USB2_SUMMARY_OID: i32 = 210;
pub const CTL_KERN_PCI_EHCI_USB2_SUMMARY: i32 = KERN_PCI_EHCI_USB2_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`26`) and Bus-Master DMA IOVA base (`0x4300_0000`) for EHCI.
pub const EHCI_VTD_DOMAIN_ID: u16 = 26;
pub const EHCI_DMA_IOVA_BASE: u64 = 0x4300_0000;

/// Intel ICH9 USB 2.0 EHCI PCI Vendor/Device IDs (`8086:293a`) and EHCI 1.0 `HCIVERSION` (`0x0100`).
pub const EHCI_INTEL_VENDOR_ID: u16 = 0x8086;
pub const EHCI_ICH9_DEVICE_ID: u16 = 0x293A;
pub const EHCI_SPEC_VERSION_1_0: u16 = 0x0100;

/// Standard USB 2.0 High-Speed `DEVICE` descriptor length (`18` bytes) and descriptor constants.
pub const EHCI_USB2_DEV_DESC_LEN: usize = 18;
pub const EHCI_USB_DT_DEVICE: u8 = 0x01;
pub const EHCI_USB_BCD_2_0: u16 = 0x0200;
pub const EHCI_USB_EP0_MAX_PACKET_HS: u8 = 64;
pub const EHCI_USB_APPLE_VID: u16 = 0x05AC;
pub const EHCI_USB_APPLE_HS_PID: u16 = 0x8006;

/// Default ICH9 EHCI root-hub topology & `PORTSC` fallback constants when offline.
pub const EHCI_DEFAULT_NUM_PORTS: u8 = 6;
pub const EHCI_DEFAULT_CONNECTED_MASK: u8 = 0x01;
pub const EHCI_PORTSC_POWERED_ENABLED_CONNECTED: u32 = 0x0000_1005;
pub const EHCI_PORTSC_POWERED: u32 = 0x0000_1000;
pub const EHCI_QTD_STATUS_OK: u16 = 0x0000;

/// Standard 18-byte USB 2.0 High-Speed Device Descriptor fallback (`bLength = 18`,
/// `bDescriptorType = 1`, `bcdUSB = 0x0200`, `bMaxPacketSize0 = 64`, `idVendor = 0x05AC` Apple Inc.,
/// `idProduct = 0x8006`).
pub const EHCI_FALLBACK_USB2_DEV_DESC: [u8; EHCI_USB2_DEV_DESC_LEN] = [
    18, 1, 0x00, 0x02, 0, 0, 0, 64, 0xAC, 0x05, 0x06, 0x80, 0x00, 0x02, 1, 2, 0, 1,
];

/// Fixed wire payload byte lengths for `/dev/ehci0` Darwin `ioctl` commands.
pub const EHCI_HC_INFO_WIRE_LEN: usize = 16;
pub const EHCI_PORT_STATUS_WIRE_LEN: usize = 8;
pub const EHCI_DEV_DESC_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOR('E', 1, EhciHcInfoWire)` (`16` bytes): queries Intel ICH9 EHCI HC & root-hub info.
pub const EHCI_IOC_GET_HC_INFO: u64 = 0x4010_4501;

/// Darwin `ioctl` `_IOWR('E', 2, EhciPortStatusWire)` (`8` bytes): reads EHCI `PORTSC[port_index]`.
pub const EHCI_IOC_PORT_STATUS: u64 = 0xC008_4502;

/// Darwin `ioctl` `_IOWR('E', 3, EhciDevDescWire)` (`24` bytes): fetches 18-byte USB 2.0 Device Descriptor.
pub const EHCI_IOC_GET_DEV_DESC: u64 = 0xC018_4503;

/// 16-byte wire payload returned by `ioctl(fd, EHCI_IOC_GET_HC_INFO, &mut info)` (`0x4010_4501`):
/// - `[0..2]`   `vendor_id: u16`     (little-endian PCI vendor ID, `0x8086` Intel)
/// - `[2..4]`   `device_id: u16`     (little-endian PCI device ID, `0x293A` ICH9 EHCI)
/// - `[4..6]`   `vtd_domain: u16`    (little-endian Intel VT-d domain ID, `26`)
/// - `[6..8]`   `hw_online: u16`     (little-endian PCIe hardware presence `0` or `1`)
/// - `[8..10]`  `hci_version: u16`   (little-endian EHCI `HCIVERSION`, `0x0100` for EHCI 1.0)
/// - `[10]`     `num_ports: u8`      (downstream root-hub port count `HCSPARAMS.N_PORTS`)
/// - `[11]`     `connected_mask: u8` (bitmask of connected downstream root-hub ports)
/// - `[12..14]` `uframe_index: u16`  (little-endian 14-bit USB 2.0 `125 us` microframe `FRINDEX`)
/// - `[14..16]` `pad0: u16`          (reserved alignment word, `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EhciHcInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub hci_version: u16,
    pub num_ports: u8,
    pub connected_mask: u8,
    pub uframe_index: u16,
    pub pad0: u16,
}

impl EhciHcInfoWire {
    pub const SIZE: usize = EHCI_HC_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hw_online: 0,
            hci_version: 0,
            num_ports: 0,
            connected_mask: 0,
            uframe_index: 0,
            pad0: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        hw_online: u16,
        hci_version: u16,
        num_ports: u8,
        connected_mask: u8,
        uframe_index: u16,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hw_online,
            hci_version,
            num_ports,
            connected_mask,
            uframe_index,
            pad0: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EHCI_HC_INFO_WIRE_LEN] {
        let mut out = [0u8; EHCI_HC_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..10].copy_from_slice(&self.hci_version.to_le_bytes());
        out[10] = self.num_ports;
        out[11] = self.connected_mask;
        out[12..14].copy_from_slice(&self.uframe_index.to_le_bytes());
        out[14..16].copy_from_slice(&self.pad0.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EHCI_HC_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            hw_online: u16::from_le_bytes([raw[6], raw[7]]),
            hci_version: u16::from_le_bytes([raw[8], raw[9]]),
            num_ports: raw[10],
            connected_mask: raw[11],
            uframe_index: u16::from_le_bytes([raw[12], raw[13]]),
            pad0: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, EHCI_IOC_PORT_STATUS, &mut req)` (`0xC008_4502`):
/// - `[0..4]` `port_index: u32` (little-endian 0-based root-hub port index)
/// - `[4..8]` `status: u32`     (little-endian EHCI `PORTSC[port_index]` operational register word)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EhciPortStatusWire {
    pub port_index: u32,
    pub status: u32,
}

impl EhciPortStatusWire {
    pub const SIZE: usize = EHCI_PORT_STATUS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_index: 0,
            status: 0,
        }
    }

    #[inline]
    pub const fn new(port_index: u32, status: u32) -> Self {
        Self { port_index, status }
    }

    #[inline]
    pub const fn new_req(port_index: u32) -> Self {
        Self {
            port_index,
            status: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EHCI_PORT_STATUS_WIRE_LEN] {
        let mut out = [0u8; EHCI_PORT_STATUS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_index.to_le_bytes());
        out[4..8].copy_from_slice(&self.status.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EHCI_PORT_STATUS_WIRE_LEN {
            return None;
        }
        let port_index = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let status = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self { port_index, status })
    }
}

/// 24-byte wire payload transferred by `ioctl(fd, EHCI_IOC_GET_DEV_DESC, &mut req)` (`0xC018_4503`):
/// - `[0..4]`  `port_index: u32` (little-endian 0-based root-hub port index)
/// - `[4..6]`  `status: u16`     (little-endian EHCI qTD completion status byte/word, `0 = OK`)
/// - `[6..24]` `desc: [u8; 18]`  (standard 18-byte USB 2.0 High-Speed `USB_DT_DEVICE` descriptor)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EhciDevDescWire {
    pub port_index: u32,
    pub status: u16,
    pub desc: [u8; EHCI_USB2_DEV_DESC_LEN],
}

impl EhciDevDescWire {
    pub const SIZE: usize = EHCI_DEV_DESC_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_index: 0,
            status: 0,
            desc: [0u8; EHCI_USB2_DEV_DESC_LEN],
        }
    }

    #[inline]
    pub const fn new(port_index: u32, status: u16, desc: [u8; EHCI_USB2_DEV_DESC_LEN]) -> Self {
        Self {
            port_index,
            status,
            desc,
        }
    }

    #[inline]
    pub const fn new_req(port_index: u32) -> Self {
        Self {
            port_index,
            status: 0,
            desc: [0u8; EHCI_USB2_DEV_DESC_LEN],
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EHCI_DEV_DESC_WIRE_LEN] {
        let mut out = [0u8; EHCI_DEV_DESC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_index.to_le_bytes());
        out[4..6].copy_from_slice(&self.status.to_le_bytes());
        out[6..EHCI_DEV_DESC_WIRE_LEN].copy_from_slice(&self.desc);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EHCI_DEV_DESC_WIRE_LEN {
            return None;
        }
        let port_index = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let status = u16::from_le_bytes([raw[4], raw[5]]);
        let mut desc = [0u8; EHCI_USB2_DEV_DESC_LEN];
        desc.copy_from_slice(&raw[6..EHCI_DEV_DESC_WIRE_LEN]);
        Some(Self {
            port_index,
            status,
            desc,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 210]` (`kern.pci_ehci_usb2_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciEhciBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub hci_version: u16,
    pub num_ports: u8,
    pub connected_mask: u8,
    pub uframe_queries: u64,
    pub port_probes: u64,
    pub async_desc_xfers: u64,
}

impl Default for PciEhciBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciEhciBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: EHCI_VTD_DOMAIN_ID,
            hci_version: EHCI_SPEC_VERSION_1_0,
            num_ports: EHCI_DEFAULT_NUM_PORTS,
            connected_mask: EHCI_DEFAULT_CONNECTED_MASK,
            uframe_queries: 0,
            port_probes: 0,
            async_desc_xfers: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} hci_ver=0x{:04x} ports={} connected_mask=0x{:x} uframe_queries={} port_probes={} async_desc_xfers={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.hci_version,
            self.num_ports,
            self.connected_mask,
            self.uframe_queries,
            self.port_probes,
            self.async_desc_xfers,
            seqlock_seq,
        )
    }
}
