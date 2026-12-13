#![forbid(unsafe_code)]

//! Stage M144 (`v27.4.0`) — BSD `/dev/tulip0` DECchip `21143` `tulip` `10/100MbE` Fast Ethernet NIC
//! (`1011:0019`, Intel VT-d Domain `29`, `IOVA = 0x4600_0000`) Character Device `ioctl` Constants
//! (`0x4018_5401`, `0xC008_5402`), `TulipInfoWire` (`24B`) & `TulipTxProbeWire` (`8B`) Codecs,
//! Deterministic L2 Ethernet Probe Frame Builder, and `sysctl kern.pci_tulip_summary` (`[1, 225]`)
//! Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the DECchip `21143` `tulip` `100MbE` NIC `/dev/tulip0`.
pub const DEV_TULIP0_PATH: &str = "/dev/tulip0";

/// `sysctl` MIB leaf OID for `kern.pci_tulip_summary` (`[CTL_KERN = 1, 225]`).
pub const KERN_PCI_TULIP_SUMMARY_OID: i32 = 225;
pub const CTL_KERN_PCI_TULIP_SUMMARY: i32 = KERN_PCI_TULIP_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`29`) and Bus-Master DMA IOVA base (`0x4600_0000`) for `21143` `tulip`.
pub const TULIP_VTD_DOMAIN_ID: u16 = 29;
pub const TULIP_DMA_IOVA_BASE: u64 = 0x4600_0000;

/// DECchip `21143` `tulip` PCI Vendor/Device IDs (`1011:0019`) and `100MbE` link/MAC/CSR5 defaults.
pub const TULIP_VENDOR_ID: u16 = 0x1011;
pub const TULIP_DEVICE_ID: u16 = 0x0019;
pub const TULIP_SPEED_100M_MBPS: u32 = 100;
pub const TULIP_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x10, 0x11, 0x19];
pub const TULIP_DEFAULT_CSR5_STATUS: u32 = 0x0066_0000;
pub const TULIP_DEFAULT_LINK_UP: bool = true;

/// Standard IEEE 802.3 Ethernet II untagged frame bounds (`14..=1518` bytes) and `64B` probe size.
pub const TULIP_ETH_MIN_FRAME_LEN: usize = 14;
pub const TULIP_ETH_MAX_FRAME_LEN: usize = 1518;
pub const TULIP_DEFAULT_PROBE_FRAME_LEN: usize = 64;
pub const TULIP_ETHERTYPE_EXPERIMENTAL_BE: [u8; 2] = [0x88, 0xB5];

/// Fixed wire payload byte lengths for `/dev/tulip0` Darwin `ioctl` commands.
pub const TULIP_INFO_WIRE_LEN: usize = 24;
pub const TULIP_TX_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('T', 1, TulipInfoWire)` (`24` bytes): queries DECchip `21143` NIC info & link state.
pub const TULIP_IOC_GET_INFO: u64 = 0x4018_5401;

/// Darwin `ioctl` `_IOWR('T', 2, TulipTxProbeWire)` (`8` bytes): transmits a synthetic L2 probe frame.
pub const TULIP_IOC_TX_PROBE: u64 = 0xC008_5402;

/// 24-byte wire payload returned by `ioctl(fd, TULIP_IOC_GET_INFO, &mut info)` (`0x4018_5401`):
/// - `[0..2]`   `vendor_id: u16`   (little-endian PCI vendor ID, `0x1011` DEC)
/// - `[2..4]`   `device_id: u16`   (little-endian PCI device ID, `0x0019` `21143` `tulip`)
/// - `[4..6]`   `vtd_domain: u16`  (little-endian Intel VT-d domain ID, `29`)
/// - `[6..8]`   `hw_online: u16`   (little-endian PCI hardware presence `0` or `1`)
/// - `[8..12]`  `speed_mbps: u32`  (little-endian negotiated link speed in Mb/s, `100` for `100BASE-TX`)
/// - `[12..16]` `csr5_status: u32` (little-endian `CSR5` status register snapshot)
/// - `[16..22]` `mac: [u8; 6]`     (6-byte IEEE 802.3 station MAC address)
/// - `[22]`     `link_up: u8`      (carrier link state `0` or `1`)
/// - `[23]`     `pad: u8`          (reserved alignment byte, `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TulipInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub speed_mbps: u32,
    pub csr5_status: u32,
    pub mac: [u8; 6],
    pub link_up: u8,
    pub pad: u8,
}

impl TulipInfoWire {
    pub const SIZE: usize = TULIP_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hw_online: 0,
            speed_mbps: 0,
            csr5_status: 0,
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
        csr5_status: u32,
        mac: [u8; 6],
        link_up: u8,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hw_online,
            speed_mbps,
            csr5_status,
            mac,
            link_up,
            pad: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; TULIP_INFO_WIRE_LEN] {
        let mut out = [0u8; TULIP_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..12].copy_from_slice(&self.speed_mbps.to_le_bytes());
        out[12..16].copy_from_slice(&self.csr5_status.to_le_bytes());
        out[16..22].copy_from_slice(&self.mac);
        out[22] = self.link_up;
        out[23] = self.pad;
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TULIP_INFO_WIRE_LEN {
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
            csr5_status: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mac,
            link_up: raw[22],
            pad: raw[23],
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, TULIP_IOC_TX_PROBE, &mut req)` (`0xC008_5402`):
/// - `[0..4]` `frame_len: u32`   (little-endian requested Ethernet II frame byte length, `14..=1518`)
/// - `[4..8]` `out_tx_pkts: u32` (little-endian cumulative transmitted probe packet count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TulipTxProbeWire {
    pub frame_len: u32,
    pub out_tx_pkts: u32,
}

impl TulipTxProbeWire {
    pub const SIZE: usize = TULIP_TX_PROBE_WIRE_LEN;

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
    pub fn encode(&self) -> [u8; TULIP_TX_PROBE_WIRE_LEN] {
        let mut out = [0u8; TULIP_TX_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.frame_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_tx_pkts.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TULIP_TX_PROBE_WIRE_LEN {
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
/// (`dst = ff:ff:ff:ff:ff:ff`, `src = src_mac`, `ethertype = 0x88B5`, `"DEC21143-TULIP-100M-TX-PROBE"` payload).
pub fn fill_tulip_probe_frame(
    src_mac: [u8; 6],
    frame_len: usize,
    buf: &mut [u8; TULIP_ETH_MAX_FRAME_LEN],
) -> Option<&[u8]> {
    if !(TULIP_ETH_MIN_FRAME_LEN..=TULIP_ETH_MAX_FRAME_LEN).contains(&frame_len) {
        return None;
    }
    buf[0..6].fill(0xFF);
    buf[6..12].copy_from_slice(&src_mac);
    buf[12..14].copy_from_slice(&TULIP_ETHERTYPE_EXPERIMENTAL_BE);
    const PAYLOAD_TAG: &[u8] = b"DEC21143-TULIP-100M-TX-PROBE";
    let mut idx = TULIP_ETH_MIN_FRAME_LEN;
    while idx < frame_len {
        buf[idx] = PAYLOAD_TAG[(idx - TULIP_ETH_MIN_FRAME_LEN) % PAYLOAD_TAG.len()];
        idx += 1;
    }
    Some(&buf[..frame_len])
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 225]` (`kern.pci_tulip_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciTulipBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub speed_mbps: u32,
    pub link_up: bool,
    pub mac: [u8; 6],
    pub info_queries: u64,
    pub tx_probes: u64,
    pub tx_bytes: u64,
}

impl Default for PciTulipBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciTulipBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: TULIP_VTD_DOMAIN_ID,
            speed_mbps: TULIP_SPEED_100M_MBPS,
            link_up: TULIP_DEFAULT_LINK_UP,
            mac: TULIP_DEFAULT_MAC,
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
