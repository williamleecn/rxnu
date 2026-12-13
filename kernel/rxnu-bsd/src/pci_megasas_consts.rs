#![forbid(unsafe_code)]

//! Stage M154 (`v29.4.0`) — BSD `/dev/megasas0` LSI `MegaRAID SAS 2108` (`megasas-gen2`,
//! `1000:0079`, Intel VT-d Domain `31`, `IOVA = 0x4800_0000`) MFI Gen2 HBA Introspection &
//! DCMD Probe Character Device `ioctl` Constants (`0x4014_4D01`, `0xC008_4D02`),
//! `MegasasInfoWire` (`20B`) & `MegasasDcmdProbeWire` (`8B`) Codecs, and
//! `sysctl kern.pci_megasas_summary` (`[1, 235]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the LSI MegaRAID SAS 2108 MFI Gen2 HBA `/dev/megasas0`.
pub const DEV_MEGASAS0_PATH: &str = "/dev/megasas0";

/// `sysctl` MIB leaf OID for `kern.pci_megasas_summary` (`[CTL_KERN = 1, 235]`).
pub const KERN_PCI_MEGASAS_SUMMARY_OID: i32 = 235;
pub const CTL_KERN_PCI_MEGASAS_SUMMARY: i32 = KERN_PCI_MEGASAS_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`31`) and Bus-Master DMA IOVA base (`0x4800_0000`) for `megasas-gen2`.
pub const MEGASAS_VTD_DOMAIN_ID: u16 = 31;
pub const MEGASAS_DMA_IOVA_BASE: u64 = 0x4800_0000;

/// LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`) PCI Vendor/Device IDs (`1000:0079`).
pub const MEGASAS_VENDOR_ID: u16 = 0x1000;
pub const MEGASAS_DEVICE_ID: u16 = 0x0079;

/// MegaRAID Firmware Interface (MFI) `MR_DCMD_CTRL_GET_INFO` management opcode (`0x0101_0000`).
pub const MFI_DCMD_CTRL_GET_INFO: u32 = 0x0101_0000;

/// MFI completion status `MFI_STAT_OK` (`0x00`) and firmware state / queue geometry defaults.
pub const MFI_STAT_OK: u32 = 0x0000_0000;
pub const MFI_FWSTATE_READY: u32 = 0xB000_0000;
pub const MFI_FWSTATE_OPERATIONAL: u32 = 0xC000_0000;
pub const MEGASAS_DEFAULT_FW_STATE: u32 = MFI_FWSTATE_OPERATIONAL;
pub const MEGASAS_DEFAULT_MAX_CMDS: u16 = 128;
pub const MEGASAS_DEFAULT_MAX_SGE: u8 = 128;

/// Fixed wire payload byte lengths for `/dev/megasas0` Darwin `ioctl` commands.
pub const MEGASAS_INFO_WIRE_LEN: usize = 20;
pub const MEGASAS_DCMD_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('M', 1, MegasasInfoWire)` (`20` bytes): queries LSI `MegaRAID SAS 2108`
/// (`1000:0079`) MFI Gen2 HBA queue geometry, VT-d domain, firmware state, and DCMD counter.
pub const MEGASAS_IOC_GET_INFO: u64 = 0x4014_4D01;

/// Darwin `ioctl` `_IOWR('M', 2, MegasasDcmdProbeWire)` (`8` bytes): submits an MFI DCMD
/// management frame probe (e.g. `MFI_DCMD_CTRL_GET_INFO = 0x0101_0000`) and returns MFI status.
pub const MEGASAS_IOC_DCMD_PROBE: u64 = 0xC008_4D02;

/// 20-byte wire payload returned by `ioctl(fd, MEGASAS_IOC_GET_INFO, &mut info)` (`0x4014_4D01`):
/// - `[0..2]`   `vendor_id: u16`  (little-endian PCI vendor ID, `0x1000` LSI Logic)
/// - `[2..4]`   `device_id: u16`  (little-endian PCI device ID, `0x0079` MegaRAID SAS 2108)
/// - `[4..6]`   `vtd_domain: u16` (little-endian Intel VT-d domain ID, `31`)
/// - `[6..8]`   `max_cmds: u16`   (little-endian maximum concurrent MFI frame commands)
/// - `[8]`      `max_sge: u8`     (maximum scatter-gather elements per MFI frame)
/// - `[9]`      `hw_online: u8`   (PCIe hardware presence `0` or `1`)
/// - `[10..12]` `pad: u16`        (reserved alignment word, `0`)
/// - `[12..16]` `fw_state: u32`   (little-endian MFI outbound scratchpad firmware state register)
/// - `[16..20]` `dcmd_count: u32` (little-endian cumulative DCMD probe count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MegasasInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub max_cmds: u16,
    pub max_sge: u8,
    pub hw_online: u8,
    pub pad: u16,
    pub fw_state: u32,
    pub dcmd_count: u32,
}

impl MegasasInfoWire {
    pub const SIZE: usize = MEGASAS_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            max_cmds: 0,
            max_sge: 0,
            hw_online: 0,
            pad: 0,
            fw_state: 0,
            dcmd_count: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        max_cmds: u16,
        max_sge: u8,
        hw_online: u8,
        fw_state: u32,
        dcmd_count: u32,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            max_cmds,
            max_sge,
            hw_online,
            pad: 0,
            fw_state,
            dcmd_count,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MEGASAS_INFO_WIRE_LEN] {
        let mut out = [0u8; MEGASAS_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.max_cmds.to_le_bytes());
        out[8] = self.max_sge;
        out[9] = self.hw_online;
        out[10..12].copy_from_slice(&self.pad.to_le_bytes());
        out[12..16].copy_from_slice(&self.fw_state.to_le_bytes());
        out[16..20].copy_from_slice(&self.dcmd_count.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MEGASAS_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            max_cmds: u16::from_le_bytes([raw[6], raw[7]]),
            max_sge: raw[8],
            hw_online: raw[9],
            pad: u16::from_le_bytes([raw[10], raw[11]]),
            fw_state: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            dcmd_count: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, MEGASAS_IOC_DCMD_PROBE, &mut req)` (`0xC008_4D02`):
/// - `[0..4]` `dcmd_opcode: u32` (little-endian MFI DCMD opcode, non-zero, e.g. `0x0101_0000`)
/// - `[4..8]` `out_status: u32`  (little-endian MFI firmware completion status, `0` = `MFI_STAT_OK`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MegasasDcmdProbeWire {
    pub dcmd_opcode: u32,
    pub out_status: u32,
}

impl MegasasDcmdProbeWire {
    pub const SIZE: usize = MEGASAS_DCMD_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            dcmd_opcode: 0,
            out_status: 0,
        }
    }

    #[inline]
    pub const fn new(dcmd_opcode: u32, out_status: u32) -> Self {
        Self {
            dcmd_opcode,
            out_status,
        }
    }

    #[inline]
    pub const fn new_req(dcmd_opcode: u32) -> Self {
        Self {
            dcmd_opcode,
            out_status: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MEGASAS_DCMD_PROBE_WIRE_LEN] {
        let mut out = [0u8; MEGASAS_DCMD_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.dcmd_opcode.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_status.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MEGASAS_DCMD_PROBE_WIRE_LEN {
            return None;
        }
        let dcmd_opcode = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let out_status = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self {
            dcmd_opcode,
            out_status,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 235]`
/// (`kern.pci_megasas_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciMegasasBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub fw_state: u32,
    pub max_cmds: u16,
    pub max_sge: u8,
    pub info_queries: u64,
    pub dcmd_probes: u64,
}

impl Default for PciMegasasBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciMegasasBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: MEGASAS_VTD_DOMAIN_ID,
            fw_state: MEGASAS_DEFAULT_FW_STATE,
            max_cmds: MEGASAS_DEFAULT_MAX_CMDS,
            max_sge: MEGASAS_DEFAULT_MAX_SGE,
            info_queries: 0,
            dcmd_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} fw_state=0x{:08x} max_cmds={} max_sge={} info_queries={} dcmd_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.fw_state,
            self.max_cmds,
            self.max_sge,
            self.info_queries,
            self.dcmd_probes,
            seqlock_seq,
        )
    }
}
