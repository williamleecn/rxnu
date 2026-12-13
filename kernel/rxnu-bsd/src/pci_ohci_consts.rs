#![forbid(unsafe_code)]

//! Stage M124 (`v23.4.0`) — BSD `/dev/ohci0` Apple KeyLargo / Intrepid USB 1.1 OHCI Controller
//! (`106b:003f`, Intel VT-d Domain `25`, `IOVA = 0x4200_0000`) Character Device `ioctl` Constants
//! (`0x4010_4F01`..`0xC018_4F03`), `OhciHcInfoWire` (`16B`), `OhciPortStatusWire` (`8B`), &
//! `OhciDevDescWire` (`24B`) Codecs, Standard `18B` USB 1.1 Apple Device Descriptor Fallback, and
//! `sysctl kern.pci_ohci_usb_summary` (`[1, 205]`) Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Apple USB 1.1 OHCI host controller `/dev/ohci0`.
pub const DEV_OHCI0_PATH: &str = "/dev/ohci0";

/// `sysctl` MIB leaf OID for `kern.pci_ohci_usb_summary` (`[CTL_KERN = 1, 205]`).
pub const KERN_PCI_OHCI_USB_SUMMARY_OID: i32 = 205;
pub const CTL_KERN_PCI_OHCI_USB_SUMMARY: i32 = KERN_PCI_OHCI_USB_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`25`) and Bus-Master DMA IOVA base (`0x4200_0000`) for OHCI.
pub const OHCI_VTD_DOMAIN_ID: u16 = 25;
pub const OHCI_DMA_IOVA_BASE: u64 = 0x4200_0000;

/// Apple KeyLargo / Intrepid USB 1.1 OHCI PCI Vendor/Device IDs (`106b:003f`) and OHCI 1.0 revision.
pub const OHCI_APPLE_VENDOR_ID: u16 = 0x106B;
pub const OHCI_APPLE_DEVICE_ID: u16 = 0x003F;
pub const OHCI_REV_1_0: u8 = 0x10;

/// Standard USB 1.1 `DEVICE` descriptor length (`18` bytes) and descriptor/vendor constants.
pub const OHCI_USB_DEV_DESC_LEN: usize = 18;
pub const OHCI_USB_DT_DEVICE: u8 = 0x01;
pub const OHCI_USB_BCD_1_1: u16 = 0x0110;
pub const OHCI_USB_APPLE_VID: u16 = 0x05AC;
pub const OHCI_USB_APPLE_PID: u16 = 0x8005;

/// Default root-hub topology & `HcRhPortStatus` fallback constants when offline.
pub const OHCI_DEFAULT_NUM_PORTS: u8 = 3;
pub const OHCI_DEFAULT_CONNECTED_MASK: u8 = 0x01;
pub const OHCI_RH_PORT_POWERED_CONNECTED: u32 = 0x0103;
pub const OHCI_RH_PORT_POWERED: u32 = 0x0100;
pub const OHCI_CC_NOERROR: u16 = 0x0000;

/// Standard 18-byte USB 1.1 Device Descriptor fallback (`bLength = 18`, `bDescriptorType = 1`,
/// `bcdUSB = 0x0110`, `bMaxPacketSize0 = 8`, `idVendor = 0x05AC` Apple Inc., `idProduct = 0x8005`).
pub const OHCI_FALLBACK_APPLE_DEV_DESC: [u8; OHCI_USB_DEV_DESC_LEN] = [
    18, 1, 0x10, 0x01, 0, 0, 0, 8, 0xAC, 0x05, 0x05, 0x80, 0x10, 0x01, 1, 2, 0, 1,
];

/// Fixed wire payload byte lengths for `/dev/ohci0` Darwin `ioctl` commands.
pub const OHCI_HC_INFO_WIRE_LEN: usize = 16;
pub const OHCI_PORT_STATUS_WIRE_LEN: usize = 8;
pub const OHCI_DEV_DESC_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOR('O', 1, OhciHcInfoWire)` (`16` bytes): queries Apple OHCI HC & root-hub info.
pub const OHCI_IOC_GET_HC_INFO: u64 = 0x4010_4F01;

/// Darwin `ioctl` `_IOWR('O', 2, OhciPortStatusWire)` (`8` bytes): reads `HcRhPortStatus[port_index]`.
pub const OHCI_IOC_PORT_STATUS: u64 = 0xC008_4F02;

/// Darwin `ioctl` `_IOWR('O', 3, OhciDevDescWire)` (`24` bytes): fetches 18-byte USB 1.1 Device Descriptor.
pub const OHCI_IOC_GET_DEV_DESC: u64 = 0xC018_4F03;

/// 16-byte wire payload returned by `ioctl(fd, OHCI_IOC_GET_HC_INFO, &mut info)` (`0x4010_4F01`):
/// - `[0..2]`   `vendor_id: u16`     (little-endian PCI vendor ID, `0x106B` Apple)
/// - `[2..4]`   `device_id: u16`     (little-endian PCI device ID, `0x003F` KeyLargo OHCI)
/// - `[4..6]`   `vtd_domain: u16`    (little-endian Intel VT-d domain ID, `25`)
/// - `[6..8]`   `hw_online: u16`     (little-endian PCIe hardware presence `0` or `1`)
/// - `[8]`      `revision: u8`       (OHCI `HcRevision & 0xFF`, `0x10` for OHCI 1.0)
/// - `[9]`      `num_ports: u8`      (downstream root-hub port count `NDP`)
/// - `[10]`     `connected_mask: u8` (bitmask of connected downstream root-hub ports)
/// - `[11]`     `pad0: u8`           (reserved alignment byte, `0`)
/// - `[12..14]` `frame_number: u16`  (little-endian 16-bit USB 1ms SOF `HcFmNumber`)
/// - `[14..16]` `pad1: u16`          (reserved alignment word, `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OhciHcInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub revision: u8,
    pub num_ports: u8,
    pub connected_mask: u8,
    pub pad0: u8,
    pub frame_number: u16,
    pub pad1: u16,
}

impl OhciHcInfoWire {
    pub const SIZE: usize = OHCI_HC_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hw_online: 0,
            revision: 0,
            num_ports: 0,
            connected_mask: 0,
            pad0: 0,
            frame_number: 0,
            pad1: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        hw_online: u16,
        revision: u8,
        num_ports: u8,
        connected_mask: u8,
        frame_number: u16,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hw_online,
            revision,
            num_ports,
            connected_mask,
            pad0: 0,
            frame_number,
            pad1: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; OHCI_HC_INFO_WIRE_LEN] {
        let mut out = [0u8; OHCI_HC_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8] = self.revision;
        out[9] = self.num_ports;
        out[10] = self.connected_mask;
        out[11] = self.pad0;
        out[12..14].copy_from_slice(&self.frame_number.to_le_bytes());
        out[14..16].copy_from_slice(&self.pad1.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < OHCI_HC_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            hw_online: u16::from_le_bytes([raw[6], raw[7]]),
            revision: raw[8],
            num_ports: raw[9],
            connected_mask: raw[10],
            pad0: raw[11],
            frame_number: u16::from_le_bytes([raw[12], raw[13]]),
            pad1: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, OHCI_IOC_PORT_STATUS, &mut req)` (`0xC008_4F02`):
/// - `[0..4]` `port_index: u32` (little-endian 0-based root-hub port index)
/// - `[4..8]` `status: u32`     (little-endian OHCI `HcRhPortStatus[port_index]` register word)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OhciPortStatusWire {
    pub port_index: u32,
    pub status: u32,
}

impl OhciPortStatusWire {
    pub const SIZE: usize = OHCI_PORT_STATUS_WIRE_LEN;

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
    pub fn encode(&self) -> [u8; OHCI_PORT_STATUS_WIRE_LEN] {
        let mut out = [0u8; OHCI_PORT_STATUS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_index.to_le_bytes());
        out[4..8].copy_from_slice(&self.status.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < OHCI_PORT_STATUS_WIRE_LEN {
            return None;
        }
        let port_index = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let status = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self { port_index, status })
    }
}

/// 24-byte wire payload transferred by `ioctl(fd, OHCI_IOC_GET_DEV_DESC, &mut req)` (`0xC018_4F03`):
/// - `[0..4]`  `port_index: u32` (little-endian 0-based root-hub port index)
/// - `[4..6]`  `status: u16`     (little-endian OHCI TD completion condition code, `0 = CC_NOERROR`)
/// - `[6..24]` `desc: [u8; 18]`  (standard 18-byte USB 1.1 `USB_DT_DEVICE` descriptor)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OhciDevDescWire {
    pub port_index: u32,
    pub status: u16,
    pub desc: [u8; OHCI_USB_DEV_DESC_LEN],
}

impl OhciDevDescWire {
    pub const SIZE: usize = OHCI_DEV_DESC_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_index: 0,
            status: 0,
            desc: [0u8; OHCI_USB_DEV_DESC_LEN],
        }
    }

    #[inline]
    pub const fn new(port_index: u32, status: u16, desc: [u8; OHCI_USB_DEV_DESC_LEN]) -> Self {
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
            desc: [0u8; OHCI_USB_DEV_DESC_LEN],
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; OHCI_DEV_DESC_WIRE_LEN] {
        let mut out = [0u8; OHCI_DEV_DESC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_index.to_le_bytes());
        out[4..6].copy_from_slice(&self.status.to_le_bytes());
        out[6..OHCI_DEV_DESC_WIRE_LEN].copy_from_slice(&self.desc);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < OHCI_DEV_DESC_WIRE_LEN {
            return None;
        }
        let port_index = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let status = u16::from_le_bytes([raw[4], raw[5]]);
        let mut desc = [0u8; OHCI_USB_DEV_DESC_LEN];
        desc.copy_from_slice(&raw[6..OHCI_DEV_DESC_WIRE_LEN]);
        Some(Self {
            port_index,
            status,
            desc,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 205]` (`kern.pci_ohci_usb_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciOhciBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub revision: u8,
    pub num_ports: u8,
    pub connected_mask: u8,
    pub frame_queries: u64,
    pub port_probes: u64,
    pub desc_xfers: u64,
}

impl Default for PciOhciBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciOhciBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: OHCI_VTD_DOMAIN_ID,
            revision: OHCI_REV_1_0,
            num_ports: OHCI_DEFAULT_NUM_PORTS,
            connected_mask: OHCI_DEFAULT_CONNECTED_MASK,
            frame_queries: 0,
            port_probes: 0,
            desc_xfers: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} rev=0x{:02x} ports={} connected_mask=0x{:x} frame_queries={} port_probes={} desc_xfers={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.revision,
            self.num_ports,
            self.connected_mask,
            self.frame_queries,
            self.port_probes,
            self.desc_xfers,
            seqlock_seq,
        )
    }
}
