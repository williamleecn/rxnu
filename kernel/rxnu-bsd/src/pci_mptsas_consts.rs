#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — BSD `/dev/mptsas0` LSI `SAS1068E` Fusion-MPT SAS
//! (`mptsas1068`, `1000:0054`, Secondary PCIe Bus `06:00.0` behind `00:1e.5` `pcie-root-port`
//! `rp6`, Intel VT-d Domain `39`, `IOVA = 0x5000_0000`) Character Device `ioctl` Constants
//! (`0x4028_5301`, `0xC020_5302`), `MptsasInfoWire` (`40B`) & `MptsasDmaProbeWire` (`32B`)
//! Codecs, and `sysctl kern.pci_mptsas_summary` (`[1, 275]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the LSI `SAS1068E` Fusion-MPT SAS HBA `/dev/mptsas0`.
pub const DEV_MPTSAS0_PATH: &str = "/dev/mptsas0";

/// `sysctl` MIB leaf OID for `kern.pci_mptsas_summary` (`[CTL_KERN = 1, 275]`).
pub const KERN_PCI_MPTSAS_SUMMARY_OID: i32 = 275;
pub const CTL_KERN_PCI_MPTSAS_SUMMARY: i32 = KERN_PCI_MPTSAS_SUMMARY_OID;

/// LSI `SAS1068E` (`mptsas1068` / `mptsas0`) PCI Vendor & Device IDs (`1000:0054`).
pub const MPTSAS_BSD_VENDOR_ID: u16 = 0x1000;
pub const MPTSAS_BSD_DEVICE_ID: u16 = 0x0054;
pub const MPTSAS_VENDOR_ID: u16 = MPTSAS_BSD_VENDOR_ID;
pub const MPTSAS_DEVICE_ID: u16 = MPTSAS_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`39`) and Secondary PCIe Bus (`6`, `06:00.0` behind `00:1e.5`
/// `pcie-root-port` `rp6`) for `/dev/mptsas0`.
pub const MPTSAS_VTD_DOMAIN_ID: u16 = 39;
pub const MPTSAS_SECONDARY_BUS_DEFAULT: u8 = 6;

/// Default SAS WWN address (`0x5258_4E55_0000_0039`), MMIO BAR1 span (`16384` bytes), Target 0
/// block capacity (`2048` blocks), VT-d Bus-Master DMA IOVA base (`0x5000_0000`), and SAS Phy port
/// count (`8`).
pub const MPTSAS_SAS_ADDRESS_DEFAULT: u64 = 0x5258_4E55_0000_0039;
pub const MPTSAS_BAR1_LEN_BYTES_DEFAULT: u64 = 16384;
pub const MPTSAS_TARGET0_BLOCKS_DEFAULT: u64 = 2048;
pub const MPTSAS_DMA_IOVA_BASE_DEFAULT: u64 = 0x5000_0000;
pub const MPTSAS_DMA_IOVA_BASE: u64 = MPTSAS_DMA_IOVA_BASE_DEFAULT;
pub const MPTSAS_PORTS_DEFAULT: u8 = 8;

/// `/dev/mptsas0` `MPTSAS_IOC_DMA_PROBE` Fusion-MPT MPI SCSI I/O Request probe opcodes, target ID
/// bound (`< 8`), IOC status (`0` = `MPI_IOCSTATUS_SUCCESS`), and deterministic `INQUIRY` product
/// signature (`"LSI-SAS1"` in little-endian `u64`).
pub const MPTSAS_PROBE_OP_INQUIRY: u32 = 1;
pub const MPTSAS_PROBE_OP_READ_CAPACITY10: u32 = 2;
pub const MPTSAS_MAX_TARGETS: u32 = 8;
pub const MPTSAS_IOC_STATUS_OK: u32 = 0;
pub const MPTSAS_INQUIRY_PRODUCT_LE_DEFAULT: u64 = u64::from_le_bytes(*b"LSI-SAS1");

/// Fixed wire payload byte lengths for `/dev/mptsas0` Darwin `ioctl` commands.
pub const MPTSAS_INFO_WIRE_LEN: usize = 40;
pub const MPTSAS_DMA_PROBE_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOR('S', 1, MptsasInfoWire)` (`40` bytes): queries LSI `SAS1068E`
/// (`1000:0054`) PCI IDs, Intel VT-d domain (`39`), secondary PCIe bus (`6`), hardware online
/// state, SAS address (`0x5258_4E55_0000_0039`), MMIO BAR1 byte span (`16384`), Target 0 block
/// capacity (`2048`), and VT-d DMA IOVA base (`0x5000_0000`).
pub const MPTSAS_IOC_GET_INFO: u64 = 0x4028_5301;

/// Darwin `ioctl` `_IOWR('S', 2, MptsasDmaProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) Fusion-MPT MPI `INQUIRY` (`op = 1`) or `READ CAPACITY(10)` (`op = 2`) DMA probe.
pub const MPTSAS_IOC_DMA_PROBE: u64 = 0xC020_5302;

/// 40-byte wire payload returned by `ioctl(fd, MPTSAS_IOC_GET_INFO, &mut info)` (`0x4028_5301`):
/// - `[0..2]`   `vendor_id: u16`      (little-endian PCI vendor ID, `0x1000` LSI Logic)
/// - `[2..4]`   `device_id: u16`      (little-endian PCI device ID, `0x0054` `SAS1068E`)
/// - `[4..6]`   `vtd_domain: u16`     (little-endian Intel VT-d domain ID, `39`)
/// - `[6]`      `pci_bus: u8`         (secondary PCIe bus behind `00:1e.5` `rp6`, default `6`)
/// - `[7]`      `hw_online: u8`       (PCI hardware/hook presence `0` or `1`)
/// - `[8..16]`  `sas_address: u64`    (little-endian 64-bit SAS address, default `0x5258_4E55_0000_0039`)
/// - `[16..24]` `bar1_len_bytes: u64` (little-endian MMIO BAR1 byte length, default `16384`)
/// - `[24..32]` `target0_blocks: u64` (little-endian Target 0 logical block count, default `2048`)
/// - `[32..40]` `dma_iova_base: u64`  (little-endian VT-d DMA IOVA base, default `0x5000_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MptsasInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub sas_address: u64,
    pub bar1_len_bytes: u64,
    pub target0_blocks: u64,
    pub dma_iova_base: u64,
}

const _: () = assert!(core::mem::size_of::<MptsasInfoWire>() == MPTSAS_INFO_WIRE_LEN);

impl MptsasInfoWire {
    pub const SIZE: usize = MPTSAS_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            sas_address: 0,
            bar1_len_bytes: 0,
            target0_blocks: 0,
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
        sas_address: u64,
        bar1_len_bytes: u64,
        target0_blocks: u64,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            sas_address,
            bar1_len_bytes,
            target0_blocks,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MPTSAS_INFO_WIRE_LEN] {
        let mut out = [0u8; MPTSAS_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..16].copy_from_slice(&self.sas_address.to_le_bytes());
        out[16..24].copy_from_slice(&self.bar1_len_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.target0_blocks.to_le_bytes());
        out[32..40].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MPTSAS_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            sas_address: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            bar1_len_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            target0_blocks: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            dma_iova_base: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, MPTSAS_IOC_DMA_PROBE, &mut req)`
/// (`0xC020_5302`):
/// - `[0..4]`   `op: u32`                     (`1` = `INQUIRY`, `2` = `READ_CAPACITY10`)
/// - `[4..8]`   `target_id: u32`              (SAS target ID `< 8`)
/// - `[8..16]`  `probe_tag: u64`              (caller-supplied 64-bit correlation tag)
/// - `[16..20]` `out_ioc_status: u32`         (Fusion-MPT IOC status word, `0` = success)
/// - `[20..24]` `out_mpi_cmds_completed: u32` (cumulative completed MPI SCSI I/O operations)
/// - `[24..32]` `out_product_or_blocks: u64`  (`"LSI-SAS1"` LE product word or block count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MptsasDmaProbeWire {
    pub op: u32,
    pub target_id: u32,
    pub probe_tag: u64,
    pub out_ioc_status: u32,
    pub out_mpi_cmds_completed: u32,
    pub out_product_or_blocks: u64,
}

const _: () = assert!(core::mem::size_of::<MptsasDmaProbeWire>() == MPTSAS_DMA_PROBE_WIRE_LEN);

impl MptsasDmaProbeWire {
    pub const SIZE: usize = MPTSAS_DMA_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_id: 0,
            probe_tag: 0,
            out_ioc_status: 0,
            out_mpi_cmds_completed: 0,
            out_product_or_blocks: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        target_id: u32,
        probe_tag: u64,
        out_ioc_status: u32,
        out_mpi_cmds_completed: u32,
        out_product_or_blocks: u64,
    ) -> Self {
        Self {
            op,
            target_id,
            probe_tag,
            out_ioc_status,
            out_mpi_cmds_completed,
            out_product_or_blocks,
        }
    }

    #[inline]
    pub const fn new_req(op: u32, target_id: u32, probe_tag: u64) -> Self {
        Self {
            op,
            target_id,
            probe_tag,
            out_ioc_status: 0,
            out_mpi_cmds_completed: 0,
            out_product_or_blocks: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MPTSAS_DMA_PROBE_WIRE_LEN] {
        let mut out = [0u8; MPTSAS_DMA_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.probe_tag.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_ioc_status.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_mpi_cmds_completed.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_product_or_blocks.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MPTSAS_DMA_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            probe_tag: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_ioc_status: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_mpi_cmds_completed: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_product_or_blocks: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 275]`
/// (`kern.pci_mptsas_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciMptsasBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub ports: u8,
    pub sas_address: u64,
    pub bar1_len_bytes: u64,
    pub target0_blocks: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub mpi_probes: u64,
}

impl Default for PciMptsasBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciMptsasBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: MPTSAS_VTD_DOMAIN_ID,
            pci_bus: MPTSAS_SECONDARY_BUS_DEFAULT,
            ports: MPTSAS_PORTS_DEFAULT,
            sas_address: MPTSAS_SAS_ADDRESS_DEFAULT,
            bar1_len_bytes: MPTSAS_BAR1_LEN_BYTES_DEFAULT,
            target0_blocks: MPTSAS_TARGET0_BLOCKS_DEFAULT,
            dma_iova_base: MPTSAS_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            mpi_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} ports={} info_queries={} mpi_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.ports,
            self.info_queries,
            self.mpi_probes,
            seqlock_seq,
        )
    }
}
