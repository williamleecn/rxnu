#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — BSD `/dev/fxp0` Intel `82559C` Fast Ethernet
//! (`i82559c`, `8086:1229`, Secondary PCIe Bus `05:00.0` behind `00:1e.4` `pcie-root-port` `rp5`,
//! Intel VT-d Domain `38`, `IOVA = 0x4F00_0000`) Character Device `ioctl` Constants
//! (`0x4020_4601`, `0xC020_4602`), `I82559cInfoWire` (`32B`) & `I82559cDmaProbeWire` (`32B`)
//! Codecs, and `sysctl kern.pci_i82559c_summary` (`[1, 270]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the Intel `82559C` Fast Ethernet controller `/dev/fxp0`.
pub const DEV_FXP0_PATH: &str = "/dev/fxp0";

/// `sysctl` MIB leaf OID for `kern.pci_i82559c_summary` (`[CTL_KERN = 1, 270]`).
pub const KERN_PCI_I82559C_SUMMARY_OID: i32 = 270;
pub const CTL_KERN_PCI_I82559C_SUMMARY: i32 = KERN_PCI_I82559C_SUMMARY_OID;

/// Intel `82559C` (`i82559c` / `fxp0`) PCI Vendor & Device IDs (`8086:1229`).
pub const FXP_BSD_VENDOR_ID: u16 = 0x8086;
pub const FXP_BSD_DEVICE_ID: u16 = 0x1229;
pub const FXP_VENDOR_ID: u16 = FXP_BSD_VENDOR_ID;
pub const FXP_DEVICE_ID: u16 = FXP_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`38`) and Secondary PCIe Bus (`5`, `05:00.0` behind `00:1e.4`
/// `pcie-root-port` `rp5`) for `/dev/fxp0`.
pub const FXP_VTD_DOMAIN_ID: u16 = 38;
pub const FXP_SECONDARY_BUS_DEFAULT: u8 = 5;

/// Default station MAC address (`52:54:00:80:86:29`), negotiated link speed (`100 Mb/s`),
/// CSR MMIO BAR0 span (`4096` bytes), and VT-d Bus-Master DMA IOVA base (`0x4F00_0000`).
pub const FXP_DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x80, 0x86, 0x29];
pub const FXP_LINK_SPEED_MBPS_DEFAULT: u16 = 100;
pub const FXP_BAR0_LEN_BYTES_DEFAULT: u64 = 4096;
pub const FXP_DMA_IOVA_BASE_DEFAULT: u64 = 0x4F00_0000;
pub const FXP_DMA_IOVA_BASE: u64 = FXP_DMA_IOVA_BASE_DEFAULT;

/// `/dev/fxp0` `FXP_IOC_DMA_PROBE` Command Unit (CU) / self-test & loopback TX probe opcodes,
/// payload bounds, and self-test status code.
pub const FXP_PROBE_OP_SELFTEST_CU_DUMP: u32 = 1;
pub const FXP_PROBE_OP_LOOPBACK_TX: u32 = 2;
pub const FXP_SELFTEST_STATUS_OK: u32 = 0;
pub const FXP_MIN_LOOPBACK_TX_LEN: u32 = 14;
pub const FXP_MAX_PAYLOAD_LEN: u32 = 1500;

/// Fixed wire payload byte lengths for `/dev/fxp0` Darwin `ioctl` commands.
pub const FXP_INFO_WIRE_LEN: usize = 32;
pub const FXP_DMA_PROBE_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOR('F', 1, I82559cInfoWire)` (`32` bytes): queries Intel `82559C`
/// (`8086:1229`) PCI IDs, Intel VT-d domain (`38`), secondary PCIe bus (`5`), hardware online
/// state, station MAC address, link speed (`100 Mb/s`), CSR MMIO BAR0 byte span (`4096`), and
/// VT-d DMA IOVA base (`0x4F00_0000`).
pub const FXP_IOC_GET_INFO: u64 = 0x4020_4601;

/// Darwin `ioctl` `_IOWR('F', 2, I82559cDmaProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) Intel `82559C` PORT Self-Test / CU Dump (`op = 1`) or Internal Loopback TX CB
/// DMA probe (`op = 2`).
pub const FXP_IOC_DMA_PROBE: u64 = 0xC020_4602;

/// 32-byte wire payload returned by `ioctl(fd, FXP_IOC_GET_INFO, &mut info)` (`0x4020_4601`):
/// - `[0..2]`   `vendor_id: u16`       (little-endian PCI vendor ID, `0x8086` Intel)
/// - `[2..4]`   `device_id: u16`       (little-endian PCI device ID, `0x1229` `82559C`)
/// - `[4..6]`   `vtd_domain: u16`      (little-endian Intel VT-d domain ID, `38`)
/// - `[6]`      `pci_bus: u8`          (secondary PCIe bus behind `00:1e.4` `rp5`, default `5`)
/// - `[7]`      `hw_online: u8`        (PCI hardware/hook presence `0` or `1`)
/// - `[8..14]`  `mac_addr: [u8; 6]`    (6-byte IEEE 802.3 station MAC address)
/// - `[14..16]` `link_speed_mbps: u16` (little-endian negotiated link speed in Mb/s, default `100`)
/// - `[16..24]` `bar0_len_bytes: u64`  (little-endian CSR MMIO BAR0 byte length, default `4096`)
/// - `[24..32]` `dma_iova_base: u64`   (little-endian VT-d DMA IOVA base, default `0x4F00_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct I82559cInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub mac_addr: [u8; 6],
    pub link_speed_mbps: u16,
    pub bar0_len_bytes: u64,
    pub dma_iova_base: u64,
}

const _: () = assert!(core::mem::size_of::<I82559cInfoWire>() == FXP_INFO_WIRE_LEN);

impl I82559cInfoWire {
    pub const SIZE: usize = FXP_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            mac_addr: [0u8; 6],
            link_speed_mbps: 0,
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
        mac_addr: [u8; 6],
        link_speed_mbps: u16,
        bar0_len_bytes: u64,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            mac_addr,
            link_speed_mbps,
            bar0_len_bytes,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; FXP_INFO_WIRE_LEN] {
        let mut out = [0u8; FXP_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..14].copy_from_slice(&self.mac_addr);
        out[14..16].copy_from_slice(&self.link_speed_mbps.to_le_bytes());
        out[16..24].copy_from_slice(&self.bar0_len_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < FXP_INFO_WIRE_LEN {
            return None;
        }
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&raw[8..14]);
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            mac_addr,
            link_speed_mbps: u16::from_le_bytes([raw[14], raw[15]]),
            bar0_len_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            dma_iova_base: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, FXP_IOC_DMA_PROBE, &mut req)`
/// (`0xC020_4602`):
/// - `[0..4]`   `op: u32`                    (`1` = `SELFTEST_CU_DUMP`, `2` = `LOOPBACK_TX`)
/// - `[4..8]`   `payload_len: u32`           (`<= 1500`, and `14..=1500` when `op == 2`)
/// - `[8..16]`  `probe_cookie: u64`          (caller-supplied 64-bit correlation cookie)
/// - `[16..20]` `out_selftest_status: u32`   (PORT self-test / CU status word, `0` = pass)
/// - `[20..24]` `out_cu_cmds_completed: u32` (cumulative completed Command Unit DMA operations)
/// - `[24..32]` `out_echo_cookie: u64`       (64-bit cookie echoed upon DMA completion)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct I82559cDmaProbeWire {
    pub op: u32,
    pub payload_len: u32,
    pub probe_cookie: u64,
    pub out_selftest_status: u32,
    pub out_cu_cmds_completed: u32,
    pub out_echo_cookie: u64,
}

const _: () = assert!(core::mem::size_of::<I82559cDmaProbeWire>() == FXP_DMA_PROBE_WIRE_LEN);

impl I82559cDmaProbeWire {
    pub const SIZE: usize = FXP_DMA_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            payload_len: 0,
            probe_cookie: 0,
            out_selftest_status: 0,
            out_cu_cmds_completed: 0,
            out_echo_cookie: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        payload_len: u32,
        probe_cookie: u64,
        out_selftest_status: u32,
        out_cu_cmds_completed: u32,
        out_echo_cookie: u64,
    ) -> Self {
        Self {
            op,
            payload_len,
            probe_cookie,
            out_selftest_status,
            out_cu_cmds_completed,
            out_echo_cookie,
        }
    }

    #[inline]
    pub const fn new_req(op: u32, payload_len: u32, probe_cookie: u64) -> Self {
        Self {
            op,
            payload_len,
            probe_cookie,
            out_selftest_status: 0,
            out_cu_cmds_completed: 0,
            out_echo_cookie: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; FXP_DMA_PROBE_WIRE_LEN] {
        let mut out = [0u8; FXP_DMA_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.payload_len.to_le_bytes());
        out[8..16].copy_from_slice(&self.probe_cookie.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_selftest_status.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_cu_cmds_completed.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_echo_cookie.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < FXP_DMA_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            payload_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            probe_cookie: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_selftest_status: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_cu_cmds_completed: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_echo_cookie: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 270]`
/// (`kern.pci_i82559c_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciI82559cBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub mac_addr: [u8; 6],
    pub link_speed_mbps: u16,
    pub bar0_len_bytes: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub dma_probes: u64,
}

impl Default for PciI82559cBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciI82559cBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: FXP_VTD_DOMAIN_ID,
            pci_bus: FXP_SECONDARY_BUS_DEFAULT,
            mac_addr: FXP_DEFAULT_MAC,
            link_speed_mbps: FXP_LINK_SPEED_MBPS_DEFAULT,
            bar0_len_bytes: FXP_BAR0_LEN_BYTES_DEFAULT,
            dma_iova_base: FXP_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            dma_probes: 0,
        }
    }

    #[inline]
    pub const fn speed_mbps(&self) -> u16 {
        self.link_speed_mbps
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} speed_mbps={} info_queries={} dma_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.link_speed_mbps,
            self.info_queries,
            self.dma_probes,
            seqlock_seq,
        )
    }
}
