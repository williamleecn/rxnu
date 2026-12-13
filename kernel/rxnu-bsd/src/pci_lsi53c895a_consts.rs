#![forbid(unsafe_code)]

//! Stage M159 (`v30.4.0`, Phase XXXII) — BSD `/dev/lsi0` LSI / Symbios `53C895A` Ultra2 Wide SCSI
//! HBA (`1000:0012`, Intel VT-d Domain `32`, `IOVA = 0x4900_0000`) SCRIPTS SRAM & Inquiry Probe
//! Character Device `ioctl` Constants (`0x4014_4C01`, `0xC008_4C02`), `Lsi53cInfoWire` (`20B`) &
//! `Lsi53cScriptsProbeWire` (`8B`) Codecs, and `sysctl kern.pci_lsi53c895a_summary` (`[1, 240]`)
//! Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the LSI / Symbios `53C895A` Ultra2 Wide SCSI HBA `/dev/lsi0`.
pub const DEV_LSI0_PATH: &str = "/dev/lsi0";

/// `sysctl` MIB leaf OID for `kern.pci_lsi53c895a_summary` (`[CTL_KERN = 1, 240]`).
pub const KERN_PCI_LSI53C895A_SUMMARY_OID: i32 = 240;
pub const CTL_KERN_PCI_LSI53C895A_SUMMARY: i32 = KERN_PCI_LSI53C895A_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`32`) and Bus-Master DMA IOVA base (`0x4900_0000`) for `lsi53c895a`.
pub const LSI53C_VTD_DOMAIN_ID: u16 = 32;
pub const LSI53C_DMA_IOVA_BASE: u64 = 0x4900_0000;

/// LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI HBA PCI Vendor/Device IDs (`1000:0012`).
pub const LSI53C_VENDOR_ID: u16 = 0x1000;
pub const LSI53C_DEVICE_ID: u16 = 0x0012;

/// Canonical `SCRATCHA` SCRIPTS DMA verification signature (`"SCSI"` = `0x5343_5349`).
pub const LSI_SCRATCHA_MAGIC: u32 = 0x5343_5349;

/// Standard SPC-3 `INQUIRY` (`0x12`), `TEST UNIT READY` (`0x00`), and invalid (`0xFF`) SCSI opcodes.
pub const SCSI_OP_INQUIRY: u8 = 0x12;
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_OP_INVALID: u8 = 0xFF;

/// Canonical LSI `53C895A` host initiator SCSI ID (`7`), `SCRATCHA` signature, and `8 KiB` SCRIPTS SRAM size.
pub const LSI53C_DEFAULT_INITIATOR_ID: u8 = 7;
pub const LSI53C_DEFAULT_SCRATCHA_SIG: u32 = LSI_SCRATCHA_MAGIC;
pub const LSI53C_DEFAULT_SRAM_BYTES: u32 = 8192;

/// Fixed wire payload byte lengths for `/dev/lsi0` Darwin `ioctl` commands.
pub const LSI53C_INFO_WIRE_LEN: usize = 20;
pub const LSI53C_SCRIPTS_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('L', 1, Lsi53cInfoWire)` (`20` bytes): queries LSI / Symbios `53C895A`
/// (`1000:0012`) Ultra2 Wide SCSI HBA initiator ID, VT-d domain, `SCRATCHA` signature, SCRIPTS
/// SRAM byte capacity, and SCRIPTS probe counter.
pub const LSI53C_IOC_GET_INFO: u64 = 0x4014_4C01;

/// Darwin `ioctl` `_IOWR('L', 2, Lsi53cScriptsProbeWire)` (`8` bytes): submits a SCRIPTS SRAM &
/// SCSI opcode DMA probe (e.g. `SCSI_OP_INQUIRY = 0x12`) and returns the `SCRATCHA` signature.
pub const LSI53C_IOC_SCRIPTS_PROBE: u64 = 0xC008_4C02;

/// 20-byte wire payload returned by `ioctl(fd, LSI53C_IOC_GET_INFO, &mut info)` (`0x4014_4C01`):
/// - `[0..2]`   `vendor_id: u16`      (little-endian PCI vendor ID, `0x1000` LSI / Symbios Logic)
/// - `[2..4]`   `device_id: u16`      (little-endian PCI device ID, `0x0012` `53C895A`)
/// - `[4..6]`   `vtd_domain: u16`     (little-endian Intel VT-d domain ID, `32`)
/// - `[6]`      `initiator_id: u8`    (Wide SCSI host initiator ID, default `7`)
/// - `[7]`      `hw_online: u8`       (PCI hardware presence `0` or `1`)
/// - `[8..12]`  `scratcha_sig: u32`   (little-endian `SCRATCHA` SCRIPTS DMA magic signature)
/// - `[12..16]` `sram_bytes: u32`     (little-endian on-chip SCRIPTS SRAM capacity in bytes)
/// - `[16..20]` `scripts_probes: u32` (little-endian cumulative SCRIPTS probe count)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lsi53cInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub initiator_id: u8,
    pub hw_online: u8,
    pub scratcha_sig: u32,
    pub sram_bytes: u32,
    pub scripts_probes: u32,
}

impl Lsi53cInfoWire {
    pub const SIZE: usize = LSI53C_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            initiator_id: 0,
            hw_online: 0,
            scratcha_sig: 0,
            sram_bytes: 0,
            scripts_probes: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        initiator_id: u8,
        hw_online: u8,
        scratcha_sig: u32,
        sram_bytes: u32,
        scripts_probes: u32,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            initiator_id,
            hw_online,
            scratcha_sig,
            sram_bytes,
            scripts_probes,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; LSI53C_INFO_WIRE_LEN] {
        let mut out = [0u8; LSI53C_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.initiator_id;
        out[7] = self.hw_online;
        out[8..12].copy_from_slice(&self.scratcha_sig.to_le_bytes());
        out[12..16].copy_from_slice(&self.sram_bytes.to_le_bytes());
        out[16..20].copy_from_slice(&self.scripts_probes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < LSI53C_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            initiator_id: raw[6],
            hw_online: raw[7],
            scratcha_sig: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            sram_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            scripts_probes: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, LSI53C_IOC_SCRIPTS_PROBE, &mut req)` (`0xC008_4C02`):
/// - `[0]`    `scsi_opcode: u8`       (SCSI CDB opcode, e.g. `SCSI_OP_INQUIRY = 0x12`; `0xFF` is invalid)
/// - `[1]`    `target_id: u8`         (Wide SCSI target ID `0..15`)
/// - `[2..4]` `pad: u16`              (reserved alignment word, `0`)
/// - `[4..8]` `out_scratcha_sig: u32` (little-endian `SCRATCHA` SCRIPTS DMA verification signature)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lsi53cScriptsProbeWire {
    pub scsi_opcode: u8,
    pub target_id: u8,
    pub pad: u16,
    pub out_scratcha_sig: u32,
}

impl Lsi53cScriptsProbeWire {
    pub const SIZE: usize = LSI53C_SCRIPTS_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            scsi_opcode: 0,
            target_id: 0,
            pad: 0,
            out_scratcha_sig: 0,
        }
    }

    #[inline]
    pub const fn new(scsi_opcode: u8, target_id: u8, out_scratcha_sig: u32) -> Self {
        Self {
            scsi_opcode,
            target_id,
            pad: 0,
            out_scratcha_sig,
        }
    }

    #[inline]
    pub const fn new_req(scsi_opcode: u8, target_id: u8) -> Self {
        Self {
            scsi_opcode,
            target_id,
            pad: 0,
            out_scratcha_sig: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; LSI53C_SCRIPTS_PROBE_WIRE_LEN] {
        let mut out = [0u8; LSI53C_SCRIPTS_PROBE_WIRE_LEN];
        out[0] = self.scsi_opcode;
        out[1] = self.target_id;
        out[2..4].copy_from_slice(&self.pad.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_scratcha_sig.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < LSI53C_SCRIPTS_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            scsi_opcode: raw[0],
            target_id: raw[1],
            pad: u16::from_le_bytes([raw[2], raw[3]]),
            out_scratcha_sig: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 240]`
/// (`kern.pci_lsi53c895a_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciLsi53c895aBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub initiator_id: u8,
    pub scratcha_sig: u32,
    pub sram_bytes: u32,
    pub info_queries: u64,
    pub scripts_probes: u64,
}

impl Default for PciLsi53c895aBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciLsi53c895aBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: LSI53C_VTD_DOMAIN_ID,
            initiator_id: LSI53C_DEFAULT_INITIATOR_ID,
            scratcha_sig: LSI_SCRATCHA_MAGIC,
            sram_bytes: LSI53C_DEFAULT_SRAM_BYTES,
            info_queries: 0,
            scripts_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} initiator_id={} scratcha=0x{:08x} sram_bytes={} info_queries={} scripts_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.initiator_id,
            self.scratcha_sig,
            self.sram_bytes,
            self.info_queries,
            self.scripts_probes,
            seqlock_seq,
        )
    }
}
