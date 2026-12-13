#![forbid(unsafe_code)]

//! Stage M139 (`v26.4.0`) — BSD `/dev/rtl8139_0` Realtek `RTL8139C+` `10/100MbE` Fast Ethernet NIC
//! (`10ec:8139`, Intel VT-d Domain `28`, `IOVA = 0x4500_0000`) Character Device `ioctl` Constants
//! (`0x4018_5201`, `0xC008_5202`), `Rtl8139InfoWire` (`24B`) & `Rtl8139TxProbeWire` (`8B`) Codecs,
//! Deterministic L2 Ethernet Probe Frame Builder, and `sysctl kern.pci_rtl8139_summary` (`[1, 220]`)
//! Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Realtek `RTL8139C+` `100MbE` NIC `/dev/rtl8139_0`.
pub const DEV_RTL8139_0_PATH: &str = "/dev/rtl8139_0";

/// `sysctl` MIB leaf OID for `kern.pci_rtl8139_summary` (`[CTL_KERN = 1, 220]`).
pub const KERN_PCI_RTL8139_SUMMARY_OID: i32 = 220;
pub const CTL_KERN_PCI_RTL8139_SUMMARY: i32 = KERN_PCI_RTL8139_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`28`) and Bus-Master DMA IOVA base (`0x4500_0000`) for `RTL8139C+`.
pub const RTL8139_VTD_DOMAIN_ID: u16 = 28;
pub const RTL8139_DMA_IOVA_BASE: u64 = 0x4500_0000;

/// Realtek `RTL8139C+` PCI Vendor/Device IDs (`10ec:8139`) and `100MbE` link/MAC defaults.
pub const RTL8139_VENDOR_ID: u16 = 0x10EC;
pub const RTL8139_DEVICE_ID: u16 = 0x8139;
pub const RTL8139_SPEED_100M_MBPS: u32 = 100;
pub const RTL8139_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x10, 0xEC, 0x39];
pub const RTL8139_DEFAULT_HW_REV: u32 = 0x7480_0000;
pub const RTL8139_DEFAULT_LINK_UP: bool = true;

/// Standard IEEE 802.3 Ethernet II untagged frame bounds (`14..=1518` bytes) and `64B` probe size.
pub const RTL8139_ETH_MIN_FRAME_LEN: usize = 14;
pub const RTL8139_ETH_MAX_FRAME_LEN: usize = 1518;
pub const RTL8139_DEFAULT_PROBE_FRAME_LEN: usize = 64;
pub const RTL8139_ETHERTYPE_EXPERIMENTAL_BE: [u8; 2] = [0x88, 0xB5];

/// Fixed wire payload byte lengths for `/dev/rtl8139_0` Darwin `ioctl` commands.
pub const RTL8139_INFO_WIRE_LEN: usize = 24;
pub const RTL8139_TX_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('R', 1, Rtl8139InfoWire)` (`24` bytes): queries `RTL8139C+` NIC info & link state.
pub const RTL8139_IOC_GET_INFO: u64 = 0x4018_5201;

/// Darwin `ioctl` `_IOWR('R', 2, Rtl8139TxProbeWire)` (`8` bytes): transmits a synthetic L2 probe frame.
pub const RTL8139_IOC_TX_PROBE: u64 = 0xC008_5202;

/// 24-byte wire payload returned by `ioctl(fd, RTL8139_IOC_GET_INFO, &mut info)` (`0x4018_5201`):
/// - `[0..2]`   `vendor_id: u16`   (little-endian PCI vendor ID, `0x10EC` Realtek)
/// - `[2..4]`   `device_id: u16`   (little-endian PCI device ID, `0x8139` `RTL8139C+`)
/// - `[4..6]`   `vtd_domain: u16`  (little-endian Intel VT-d domain ID, `28`)
/// - `[6..8]`   `hw_online: u16`   (little-endian PCI hardware presence `0` or `1`)
/// - `[8..12]`  `speed_mbps: u32`  (little-endian negotiated link speed in Mb/s, `100` for `100BASE-TX`)
/// - `[12..16]` `hw_rev: u32`      (little-endian `TCR` hardware revision identifier)
/// - `[16..22]` `mac: [u8; 6]`     (6-byte IEEE 802.3 station MAC address)
/// - `[22]`     `link_up: u8`      (carrier link state `0` or `1`)
/// - `[23]`     `pad: u8`          (reserved alignment byte, `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rtl8139InfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub speed_mbps: u32,
    pub hw_rev: u32,
    pub mac: [u8; 6],
    pub link_up: u8,
    pub pad: u8,
}

impl Rtl8139InfoWire {
    pub const SIZE: usize = RTL8139_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hw_online: 0,
            speed_mbps: 0,
            hw_rev: 0,
            mac: [0u8; 6],
            link_up: 0,
            pad: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        hw_online: u16,
        speed_mbps: u32,
        hw_rev: u32,
        mac: [u8; 6],
        link_up: u8,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hw_online,
            speed_mbps,
            hw_rev,
            mac,
            link_up,
            pad: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; RTL8139_INFO_WIRE_LEN] {
        let mut out = [0u8; RTL8139_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..12].copy_from_slice(&self.speed_mbps.to_le_bytes());
        out[12..16].copy_from_slice(&self.hw_rev.to_le_bytes());
        out[16..22].copy_from_slice(&self.mac);
        out[22] = self.link_up;
        out[23] = self.pad;
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RTL8139_INFO_WIRE_LEN {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&raw[16..22]);
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            hw_online: u16::from_le_bytes([raw[6], raw[7]]),
            speed_mbps: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            hw_rev: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mac,
            link_up: raw[22],
            pad: raw[23],
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, RTL8139_IOC_TX_PROBE, &mut req)` (`0xC008_5202`):
/// - `[0..4]` `frame_len: u32`   (little-endian requested Ethernet II frame byte length, `14..=1518`)
/// - `[4..8]` `out_tx_pkts: u32` (little-endian cumulative transmitted probe packet count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rtl8139TxProbeWire {
    pub frame_len: u32,
    pub out_tx_pkts: u32,
}

impl Rtl8139TxProbeWire {
    pub const SIZE: usize = RTL8139_TX_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            frame_len: 0,
            out_tx_pkts: 0,
        }
    }

    #[inline]
    pub const fn new(frame_len: u32, out_tx_pkts: u32) -> Self {
        Self {
            frame_len,
            out_tx_pkts,
        }
    }

    #[inline]
    pub const fn new_req(frame_len: u32) -> Self {
        Self {
            frame_len,
            out_tx_pkts: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; RTL8139_TX_PROBE_WIRE_LEN] {
        let mut out = [0u8; RTL8139_TX_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.frame_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_tx_pkts.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RTL8139_TX_PROBE_WIRE_LEN {
            return None;
        }
        let frame_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let out_tx_pkts = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self {
            frame_len,
            out_tx_pkts,
        })
    }
}

/// Fills `buf[..frame_len]` with a deterministic IEEE 802.3 Ethernet II L2 probe frame
/// (`dst = ff:ff:ff:ff:ff:ff`, `src = src_mac`, `ethertype = 0x88B5`, `"RTL8139-100M-TX-PROBE"` payload).
pub fn fill_rtl8139_probe_frame(
    src_mac: [u8; 6],
    frame_len: usize,
    buf: &mut [u8; RTL8139_ETH_MAX_FRAME_LEN],
) -> Option<&[u8]> {
    if !(RTL8139_ETH_MIN_FRAME_LEN..=RTL8139_ETH_MAX_FRAME_LEN).contains(&frame_len) {
        return None;
    }
    buf[0..6].fill(0xFF);
    buf[6..12].copy_from_slice(&src_mac);
    buf[12..14].copy_from_slice(&RTL8139_ETHERTYPE_EXPERIMENTAL_BE);
    const PAYLOAD_TAG: &[u8] = b"RTL8139-100M-TX-PROBE";
    let mut idx = RTL8139_ETH_MIN_FRAME_LEN;
    while idx < frame_len {
        buf[idx] = PAYLOAD_TAG[(idx - RTL8139_ETH_MIN_FRAME_LEN) % PAYLOAD_TAG.len()];
        idx += 1;
    }
    Some(&buf[..frame_len])
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 220]` (`kern.pci_rtl8139_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciRtl8139BsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub speed_mbps: u32,
    pub link_up: bool,
    pub mac: [u8; 6],
    pub info_queries: u64,
    pub tx_probes: u64,
    pub tx_bytes: u64,
}

impl Default for PciRtl8139BsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciRtl8139BsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: RTL8139_VTD_DOMAIN_ID,
            speed_mbps: RTL8139_SPEED_100M_MBPS,
            link_up: RTL8139_DEFAULT_LINK_UP,
            mac: RTL8139_DEFAULT_MAC,
            info_queries: 0,
            tx_probes: 0,
            tx_bytes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} speed_mbps={} link_up={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} info_queries={} tx_probes={} tx_bytes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.speed_mbps,
            u8::from(self.link_up),
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5],
            self.info_queries,
            self.tx_probes,
            self.tx_bytes,
            seqlock_seq,
        )
    }
}
