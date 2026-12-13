#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Bicentennial Phase XL) — BSD `/dev/em0` Intel `82545EM` Gigabit Ethernet
//! (`e1000-82545em`, `8086:100F`, Secondary PCIe Bus `07:00.0` behind `00:1e.6` `pcie-root-port`
//! `rp7`, completing full `Bus 0..=7` 8-bus ECAM, Intel VT-d Domain `40`, `IOVA = 0x5100_0000`)
//! Character Device `ioctl` Constants (`0x4028_4501`, `0xC020_4502`), `Em82545InfoWire` (`40B`) &
//! `Em82545DmaProbeWire` (`32B`) Codecs, and `sysctl kern.pci_e1000_82545em_summary` (`[1, 280]`)
//! Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Intel `82545EM` Gigabit Ethernet controller `/dev/em0`.
pub const DEV_EM0_PATH: &str = "/dev/em0";

/// `sysctl` MIB leaf OID for `kern.pci_e1000_82545em_summary` (`[CTL_KERN = 1, 280]`).
pub const KERN_PCI_E1000_82545EM_SUMMARY_OID: i32 = 280;
pub const CTL_KERN_PCI_E1000_82545EM_SUMMARY: i32 = KERN_PCI_E1000_82545EM_SUMMARY_OID;

/// Intel `82545EM` (`e1000-82545em` / `em0`) PCI Vendor & Device IDs (`8086:100F`).
pub const EM82545_BSD_VENDOR_ID: u16 = 0x8086;
pub const EM82545_BSD_DEVICE_ID: u16 = 0x100F;
pub const EM82545_VENDOR_ID: u16 = EM82545_BSD_VENDOR_ID;
pub const EM82545_DEVICE_ID: u16 = EM82545_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`40`) and Secondary PCIe Bus (`7`, `07:00.0` behind `00:1e.6`
/// `pcie-root-port` `rp7`, completing the 8-bus `Bus 0..=7` ECAM fabric) for `/dev/em0`.
pub const EM82545_VTD_DOMAIN_ID: u16 = 40;
pub const EM82545_SECONDARY_BUS_DEFAULT: u8 = 7;

/// Default station MAC address (`52:54:00:80:86:0F`), Gigabit link speed (`1000 Mb/s`),
/// CSR MMIO BAR0 span (`131_072` bytes / `128 KiB`), and VT-d Bus-Master DMA IOVA base
/// (`0x5100_0000`).
pub const EM82545_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x80, 0x86, 0x0F];
pub const EM82545_SPEED_MBPS_DEFAULT: u32 = 1000;
pub const EM82545_BAR0_LEN_BYTES_DEFAULT: u64 = 131_072;
pub const EM82545_DMA_IOVA_BASE_DEFAULT: u64 = 0x5100_0000;
pub const EM82545_DMA_IOVA_BASE: u64 = EM82545_DMA_IOVA_BASE_DEFAULT;

/// `/dev/em0` `EM82545_IOC_DMA_PROBE` MicroWire EEPROM / Marvell `88E1011` Alaska MII PHY
/// (`op = 1`) & Legacy TX Descriptor Ring Bus-Master DMA (`op = 2`) probe opcodes, Ethernet frame
/// bounds (`64..=1514` for TX DMA, `0..=1514` for EEPROM/PHY), status code (`0`), and deterministic
/// fallback signature (`0x8086_100F_0141_0C20`).
pub const EM82545_PROBE_OP_EEPROM_PHY: u32 = 1;
pub const EM82545_PROBE_OP_TX_DMA_RING: u32 = 2;
pub const EM82545_PROBE_STATUS_OK: u32 = 0;
pub const EM82545_MIN_TX_FRAME_LEN: u32 = 64;
pub const EM82545_MAX_FRAME_LEN: u32 = 1514;
pub const EM82545_FALLBACK_PHY_SIGNATURE: u64 = 0x8086_100F_0141_0C20;

/// Fixed wire payload byte lengths for `/dev/em0` Darwin `ioctl` commands.
pub const EM82545_INFO_WIRE_LEN: usize = 40;
pub const EM82545_DMA_PROBE_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOR('E', 1, Em82545InfoWire)` (`40` bytes): queries Intel `82545EM`
/// (`8086:100F`) PCI IDs, Intel VT-d domain (`40`), secondary PCIe bus (`7`), hardware online
/// state, station MAC address, link speed (`1000 Mb/s`), CSR MMIO BAR0 byte span (`131072`), and
/// VT-d DMA IOVA base (`0x5100_0000`).
pub const EM82545_IOC_GET_INFO: u64 = 0x4028_4501;

/// Darwin `ioctl` `_IOWR('E', 2, Em82545DmaProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) Intel `82545EM` EEPROM/MDIC PHY (`op = 1`) or TX Descriptor Ring DMA (`op = 2`)
/// probe.
pub const EM82545_IOC_DMA_PROBE: u64 = 0xC020_4502;

/// 40-byte wire payload returned by `ioctl(fd, EM82545_IOC_GET_INFO, &mut info)` (`0x4028_4501`):
/// - `[0..2]`   `vendor_id: u16`      (little-endian PCI vendor ID, `0x8086` Intel)
/// - `[2..4]`   `device_id: u16`      (little-endian PCI device ID, `0x100F` `82545EM`)
/// - `[4..6]`   `vtd_domain: u16`     (little-endian Intel VT-d domain ID, `40`)
/// - `[6]`      `pci_bus: u8`         (secondary PCIe bus behind `00:1e.6` `rp7`, default `7`)
/// - `[7]`      `hw_online: u8`       (PCI hardware/hook presence `0` or `1`)
/// - `[8..14]`  `mac: [u8; 6]`        (6-byte IEEE 802.3 station MAC address)
/// - `[14..16]` `reserved: u16`       (reserved alignment pad, `0`)
/// - `[16..20]` `speed_mbps: u32`     (little-endian negotiated link speed in Mb/s, default `1000`)
/// - `[20..24]` `reserved2: u32`      (reserved alignment pad, `0`)
/// - `[24..32]` `bar0_len_bytes: u64` (little-endian CSR MMIO BAR0 byte length, default `131072`)
/// - `[32..40]` `dma_iova_base: u64`  (little-endian VT-d DMA IOVA base, default `0x5100_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Em82545InfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub mac: [u8; 6],
    pub reserved: u16,
    pub speed_mbps: u32,
    pub reserved2: u32,
    pub bar0_len_bytes: u64,
    pub dma_iova_base: u64,
}

const _: () = assert!(core::mem::size_of::<Em82545InfoWire>() == EM82545_INFO_WIRE_LEN);

impl Em82545InfoWire {
    pub const SIZE: usize = EM82545_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            mac: [0u8; 6],
            reserved: 0,
            speed_mbps: 0,
            reserved2: 0,
            bar0_len_bytes: 0,
            dma_iova_base: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        pci_bus: u8,
        hw_online: u8,
        mac: [u8; 6],
        speed_mbps: u32,
        bar0_len_bytes: u64,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            mac,
            reserved: 0,
            speed_mbps,
            reserved2: 0,
            bar0_len_bytes,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EM82545_INFO_WIRE_LEN] {
        let mut out = [0u8; EM82545_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..14].copy_from_slice(&self.mac);
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..20].copy_from_slice(&self.speed_mbps.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved2.to_le_bytes());
        out[24..32].copy_from_slice(&self.bar0_len_bytes.to_le_bytes());
        out[32..40].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EM82545_INFO_WIRE_LEN {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&raw[8..14]);
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            mac,
            reserved: u16::from_le_bytes([raw[14], raw[15]]),
            speed_mbps: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            reserved2: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            bar0_len_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            dma_iova_base: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, EM82545_IOC_DMA_PROBE, &mut req)`
/// (`0xC020_4502`):
/// - `[0..4]`   `op: u32`                    (`1` = `EEPROM_PHY`, `2` = `TX_DMA_RING`)
/// - `[4..8]`   `frame_len: u32`             (`0..=1514` for `op == 1`, `64..=1514` for `op == 2`)
/// - `[8..16]`  `probe_tag: u64`             (caller-supplied 64-bit correlation tag)
/// - `[16..20]` `out_status: u32`            (probe completion status word, `0` = pass)
/// - `[20..24]` `out_dma_ops_completed: u32` (cumulative completed `82545EM` DMA/PHY operations)
/// - `[24..32]` `out_digest_or_phy: u64`     (64-bit TX/RX ring digest or EEPROM/PHY ID word)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Em82545DmaProbeWire {
    pub op: u32,
    pub frame_len: u32,
    pub probe_tag: u64,
    pub out_status: u32,
    pub out_dma_ops_completed: u32,
    pub out_digest_or_phy: u64,
}

const _: () = assert!(core::mem::size_of::<Em82545DmaProbeWire>() == EM82545_DMA_PROBE_WIRE_LEN);

impl Em82545DmaProbeWire {
    pub const SIZE: usize = EM82545_DMA_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            frame_len: 0,
            probe_tag: 0,
            out_status: 0,
            out_dma_ops_completed: 0,
            out_digest_or_phy: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        frame_len: u32,
        probe_tag: u64,
        out_status: u32,
        out_dma_ops_completed: u32,
        out_digest_or_phy: u64,
    ) -> Self {
        Self {
            op,
            frame_len,
            probe_tag,
            out_status,
            out_dma_ops_completed,
            out_digest_or_phy,
        }
    }

    #[inline]
    pub const fn new_req(op: u32, frame_len: u32, probe_tag: u64) -> Self {
        Self {
            op,
            frame_len,
            probe_tag,
            out_status: 0,
            out_dma_ops_completed: 0,
            out_digest_or_phy: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; EM82545_DMA_PROBE_WIRE_LEN] {
        let mut out = [0u8; EM82545_DMA_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.frame_len.to_le_bytes());
        out[8..16].copy_from_slice(&self.probe_tag.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_status.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_dma_ops_completed.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_digest_or_phy.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EM82545_DMA_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            frame_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            probe_tag: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_status: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_dma_ops_completed: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_digest_or_phy: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 280]`
/// (`kern.pci_e1000_82545em_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciE100082545emBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub mac: [u8; 6],
    pub speed_mbps: u32,
    pub bar0_len_bytes: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub dma_probes: u64,
}

impl Default for PciE100082545emBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciE100082545emBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: EM82545_VTD_DOMAIN_ID,
            pci_bus: EM82545_SECONDARY_BUS_DEFAULT,
            mac: EM82545_DEFAULT_MAC,
            speed_mbps: EM82545_SPEED_MBPS_DEFAULT,
            bar0_len_bytes: EM82545_BAR0_LEN_BYTES_DEFAULT,
            dma_iova_base: EM82545_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            dma_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} speed_mbps={} info_queries={} dma_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.speed_mbps,
            self.info_queries,
            self.dma_probes,
            seqlock_seq,
        )
    }
}
