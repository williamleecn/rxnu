#![forbid(unsafe_code)]

//! Stage M134 (`v25.4.0`) — BSD `/dev/vmxnet0` VMware `vmxnet3` Paravirtual `10GbE` Ethernet NIC
//! (`15ad:07b0`, Intel VT-d Domain `27`, `IOVA = 0x4400_0000`) Character Device `ioctl` Constants
//! (`0x4018_5601`, `0xC008_5602`), `Vmxnet3InfoWire` (`24B`) & `Vmxnet3TxProbeWire` (`8B`) Codecs,
//! Deterministic L2 Ethernet Probe Frame Builder, and `sysctl kern.pci_vmxnet3_summary` (`[1, 215]`)
//! Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the VMware `vmxnet3` `10GbE` NIC `/dev/vmxnet0`.
pub const DEV_VMXNET0_PATH: &str = "/dev/vmxnet0";

/// `sysctl` MIB leaf OID for `kern.pci_vmxnet3_summary` (`[CTL_KERN = 1, 215]`).
pub const KERN_PCI_VMXNET3_SUMMARY_OID: i32 = 215;
pub const CTL_KERN_PCI_VMXNET3_SUMMARY: i32 = KERN_PCI_VMXNET3_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`27`) and Bus-Master DMA IOVA base (`0x4400_0000`) for `vmxnet3`.
pub const VMXNET3_VTD_DOMAIN_ID: u16 = 27;
pub const VMXNET3_DMA_IOVA_BASE: u64 = 0x4400_0000;

/// VMware `vmxnet3` PCI Vendor/Device IDs (`15ad:07b0`) and link/MAC defaults.
pub const VMXNET3_VENDOR_ID: u16 = 0x15AD;
pub const VMXNET3_DEVICE_ID: u16 = 0x07B0;
pub const VMXNET3_SPEED_10GBE_MBPS: u32 = 10_000;
pub const VMXNET3_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07];
pub const VMXNET3_DEFAULT_VER_MASK: u32 = 0x0000_0001;
pub const VMXNET3_DEFAULT_LINK_UP: bool = true;

/// Standard IEEE 802.3 Ethernet II untagged frame bounds (`14..=1518` bytes) and `64B` probe size.
pub const VMXNET3_ETH_MIN_FRAME_LEN: usize = 14;
pub const VMXNET3_ETH_MAX_FRAME_LEN: usize = 1518;
pub const VMXNET3_DEFAULT_PROBE_FRAME_LEN: usize = 64;
pub const VMXNET3_ETHERTYPE_EXPERIMENTAL_BE: [u8; 2] = [0x88, 0xB5];

/// Fixed wire payload byte lengths for `/dev/vmxnet0` Darwin `ioctl` commands.
pub const VMXNET3_INFO_WIRE_LEN: usize = 24;
pub const VMXNET3_TX_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('V', 1, Vmxnet3InfoWire)` (`24` bytes): queries `vmxnet3` NIC info & link state.
pub const VMXNET3_IOC_GET_INFO: u64 = 0x4018_5601;

/// Darwin `ioctl` `_IOWR('V', 2, Vmxnet3TxProbeWire)` (`8` bytes): transmits a synthetic L2 probe frame.
pub const VMXNET3_IOC_TX_PROBE: u64 = 0xC008_5602;

/// 24-byte wire payload returned by `ioctl(fd, VMXNET3_IOC_GET_INFO, &mut info)` (`0x4018_5601`):
/// - `[0..2]`   `vendor_id: u16`   (little-endian PCI vendor ID, `0x15AD` VMware)
/// - `[2..4]`   `device_id: u16`   (little-endian PCI device ID, `0x07B0` `vmxnet3`)
/// - `[4..6]`   `vtd_domain: u16`  (little-endian Intel VT-d domain ID, `27`)
/// - `[6..8]`   `hw_online: u16`   (little-endian PCIe hardware presence `0` or `1`)
/// - `[8..12]`  `speed_mbps: u32`  (little-endian negotiated link speed in Mb/s, `10_000` for `10GbE`)
/// - `[12..16]` `ver_mask: u32`    (little-endian `VRRS` / `UVRS` revision bitmask)
/// - `[16..22]` `mac: [u8; 6]`     (6-byte IEEE 802.3 station MAC address)
/// - `[22]`     `link_up: u8`      (carrier link state `0` or `1`)
/// - `[23]`     `pad: u8`          (reserved alignment byte, `0`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vmxnet3InfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub speed_mbps: u32,
    pub ver_mask: u32,
    pub mac: [u8; 6],
    pub link_up: u8,
    pub pad: u8,
}

impl Vmxnet3InfoWire {
    pub const SIZE: usize = VMXNET3_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            hw_online: 0,
            speed_mbps: 0,
            ver_mask: 0,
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
        ver_mask: u32,
        mac: [u8; 6],
        link_up: u8,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            hw_online,
            speed_mbps,
            ver_mask,
            mac,
            link_up,
            pad: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMXNET3_INFO_WIRE_LEN] {
        let mut out = [0u8; VMXNET3_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..12].copy_from_slice(&self.speed_mbps.to_le_bytes());
        out[12..16].copy_from_slice(&self.ver_mask.to_le_bytes());
        out[16..22].copy_from_slice(&self.mac);
        out[22] = self.link_up;
        out[23] = self.pad;
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMXNET3_INFO_WIRE_LEN {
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
            ver_mask: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            mac,
            link_up: raw[22],
            pad: raw[23],
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, VMXNET3_IOC_TX_PROBE, &mut req)` (`0xC008_5602`):
/// - `[0..4]` `frame_len: u32`   (little-endian requested Ethernet II frame byte length, `14..=1518`)
/// - `[4..8]` `out_tx_pkts: u32` (little-endian cumulative transmitted probe packet count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vmxnet3TxProbeWire {
    pub frame_len: u32,
    pub out_tx_pkts: u32,
}

impl Vmxnet3TxProbeWire {
    pub const SIZE: usize = VMXNET3_TX_PROBE_WIRE_LEN;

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
    pub fn encode(&self) -> [u8; VMXNET3_TX_PROBE_WIRE_LEN] {
        let mut out = [0u8; VMXNET3_TX_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.frame_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_tx_pkts.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMXNET3_TX_PROBE_WIRE_LEN {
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
/// (`dst = ff:ff:ff:ff:ff:ff`, `src = src_mac`, `ethertype = 0x88B5`, `"VMXNET3-10GBE"` payload).
pub fn fill_vmxnet3_probe_frame(
    src_mac: [u8; 6],
    frame_len: usize,
    buf: &mut [u8; VMXNET3_ETH_MAX_FRAME_LEN],
) -> Option<&[u8]> {
    if !(VMXNET3_ETH_MIN_FRAME_LEN..=VMXNET3_ETH_MAX_FRAME_LEN).contains(&frame_len) {
        return None;
    }
    buf[0..6].fill(0xFF);
    buf[6..12].copy_from_slice(&src_mac);
    buf[12..14].copy_from_slice(&VMXNET3_ETHERTYPE_EXPERIMENTAL_BE);
    const PAYLOAD_TAG: &[u8] = b"VMXNET3-10GBE-TX-PROBE";
    let mut idx = VMXNET3_ETH_MIN_FRAME_LEN;
    while idx < frame_len {
        buf[idx] = PAYLOAD_TAG[(idx - VMXNET3_ETH_MIN_FRAME_LEN) % PAYLOAD_TAG.len()];
        idx += 1;
    }
    Some(&buf[..frame_len])
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 215]` (`kern.pci_vmxnet3_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciVmxnet3BsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub speed_mbps: u32,
    pub link_up: bool,
    pub mac: [u8; 6],
    pub info_queries: u64,
    pub tx_probes: u64,
    pub tx_bytes: u64,
}

impl Default for PciVmxnet3BsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciVmxnet3BsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: VMXNET3_VTD_DOMAIN_ID,
            speed_mbps: VMXNET3_SPEED_10GBE_MBPS,
            link_up: VMXNET3_DEFAULT_LINK_UP,
            mac: VMXNET3_DEFAULT_MAC,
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
