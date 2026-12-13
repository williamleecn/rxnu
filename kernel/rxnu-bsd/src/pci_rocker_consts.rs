#![forbid(unsafe_code)]

//! Stage M164 (`v31.4.0`, Phase XXXIII) — BSD `/dev/rocker0` QEMU `Rocker` Hardware OF-DPA
//! Multi-Port 10GbE OpenFlow Switch (`1b36:0006`, Intel VT-d Domain `33`, `IOVA = 0x4A00_0000`)
//! Switch Introspection & OF-DPA TLV Flow Probe Character Device `ioctl` Constants
//! (`0x4018_5201`, `0xC008_5202`), `RockerInfoWire` (`24B`) & `RockerOfdpaProbeWire` (`8B`)
//! Codecs, and `sysctl kern.pci_rocker_summary` (`[1, 245]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the QEMU `Rocker` OF-DPA 10GbE OpenFlow Switch `/dev/rocker0`.
pub const DEV_ROCKER0_PATH: &str = "/dev/rocker0";

/// `sysctl` MIB leaf OID for `kern.pci_rocker_summary` (`[CTL_KERN = 1, 245]`).
pub const KERN_PCI_ROCKER_SUMMARY_OID: i32 = 245;
pub const CTL_KERN_PCI_ROCKER_SUMMARY: i32 = KERN_PCI_ROCKER_SUMMARY_OID;

/// Intel VT-d IOMMU Domain ID (`33`) and Bus-Master DMA IOVA base (`0x4A00_0000`) for `rocker`.
pub const ROCKER_VTD_DOMAIN_ID: u16 = 33;
pub const ROCKER_DMA_IOVA_BASE: u64 = 0x4A00_0000;

/// Red Hat / QEMU `Rocker` Hardware OF-DPA Switch PCI Vendor/Device IDs (`1b36:0006`).
pub const ROCKER_VENDOR_ID: u16 = 0x1b36;
pub const ROCKER_DEVICE_ID: u16 = 0x0006;

/// Canonical QEMU `Rocker` `BOGUS_REG` (`0x0000`) hardware verification signature (`0xDEAD_BABE`).
pub const ROCKER_BOGUS_MAGIC: u32 = 0xDEAD_BABE;

/// Canonical RXNU default 64-bit `LOWER_PORT_PHYS_SWITCH_ID` (`"RXNU\0\0\0\x33"`).
pub const ROCKER_DEFAULT_SWITCH_ID: u64 = 0x5258_4E55_0000_0033;

/// Default physical 10GbE front-panel port count (`4`) exposed by QEMU `Rocker`.
pub const ROCKER_DEFAULT_PHYS_PORTS: u32 = 4;

/// QEMU `Rocker` command descriptor ring TLV types (`ROCKER_TLV_CMD_TYPE_*`).
pub const ROCKER_CMD_INVALID: u16 = 0;
pub const ROCKER_CMD_GET_PORT_SETTINGS: u16 = 1;
pub const ROCKER_CMD_OF_DPA_FLOW_ADD: u16 = 7;
pub const ROCKER_CMD_OF_DPA_FLOW_MOD: u16 = 8;
pub const ROCKER_CMD_OF_DPA_FLOW_DEL: u16 = 9;
pub const ROCKER_CMD_OF_DPA_GROUP_ADD: u16 = 11;

/// Canonical Broadcom OF-DPA pipeline table identifiers (`ROCKER_OF_DPA_TABLE_ID_*`).
pub const ROCKER_OF_DPA_TABLE_ID_INGRESS_PORT: u16 = 0;
pub const ROCKER_OF_DPA_TABLE_ID_VLAN: u16 = 10;
pub const ROCKER_OF_DPA_TABLE_ID_TERMINATION_MAC: u16 = 20;
pub const ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING: u16 = 30;
pub const ROCKER_OF_DPA_TABLE_ID_BRIDGING: u16 = 50;
pub const ROCKER_OF_DPA_TABLE_ID_ACL_POLICY: u16 = 60;

/// Fixed wire payload byte lengths for `/dev/rocker0` Darwin `ioctl` commands.
pub const ROCKER_INFO_WIRE_LEN: usize = 24;
pub const ROCKER_OFDPA_PROBE_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOR('R', 1, RockerInfoWire)` (`24` bytes): queries QEMU `Rocker` (`1b36:0006`)
/// OF-DPA switch PCI IDs, Intel VT-d domain (`33`), physical port count, `BOGUS` magic register,
/// cumulative OF-DPA command probe counter, and 64-bit switch datapath ID.
pub const ROCKER_IOC_GET_INFO: u64 = 0x4018_5201;

/// Darwin `ioctl` `_IOWR('R', 2, RockerOfdpaProbeWire)` (`8` bytes): submits an OF-DPA TLV command
/// descriptor probe (e.g. `ROCKER_CMD_OF_DPA_FLOW_ADD = 7`) and returns the `BOGUS` magic signature.
pub const ROCKER_IOC_OFDPA_PROBE: u64 = 0xC008_5202;

/// 24-byte wire payload returned by `ioctl(fd, ROCKER_IOC_GET_INFO, &mut info)` (`0x4018_5201`):
/// - `[0..2]`   `vendor_id: u16`   (little-endian PCI vendor ID, `0x1b36` Red Hat / QEMU)
/// - `[2..4]`   `device_id: u16`   (little-endian PCI device ID, `0x0006` `Rocker` OF-DPA switch)
/// - `[4..6]`   `vtd_domain: u16`  (little-endian Intel VT-d domain ID, `33`)
/// - `[6]`      `phys_ports: u8`   (front-panel 10GbE physical port count, default `4`)
/// - `[7]`      `hw_online: u8`    (PCI hardware presence `0` or `1`)
/// - `[8..12]`  `bogus_magic: u32` (little-endian `BOGUS_REG` signature, `0xDEAD_BABE`)
/// - `[12..16]` `cmd_probes: u32`  (little-endian cumulative OF-DPA TLV probe count)
/// - `[16..24]` `switch_id: u64`   (little-endian 64-bit OpenFlow switch datapath identifier)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RockerInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub phys_ports: u8,
    pub hw_online: u8,
    pub bogus_magic: u32,
    pub cmd_probes: u32,
    pub switch_id: u64,
}

impl RockerInfoWire {
    pub const SIZE: usize = ROCKER_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            phys_ports: 0,
            hw_online: 0,
            bogus_magic: 0,
            cmd_probes: 0,
            switch_id: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vendor_id: u16,
        device_id: u16,
        vtd_domain: u16,
        phys_ports: u8,
        hw_online: u8,
        bogus_magic: u32,
        cmd_probes: u32,
        switch_id: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            phys_ports,
            hw_online,
            bogus_magic,
            cmd_probes,
            switch_id,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ROCKER_INFO_WIRE_LEN] {
        let mut out = [0u8; ROCKER_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.phys_ports;
        out[7] = self.hw_online;
        out[8..12].copy_from_slice(&self.bogus_magic.to_le_bytes());
        out[12..16].copy_from_slice(&self.cmd_probes.to_le_bytes());
        out[16..24].copy_from_slice(&self.switch_id.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ROCKER_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            phys_ports: raw[6],
            hw_online: raw[7],
            bogus_magic: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            cmd_probes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            switch_id: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 8-byte wire payload transferred by `ioctl(fd, ROCKER_IOC_OFDPA_PROBE, &mut req)` (`0xC008_5202`):
/// - `[0..2]` `cmd_type: u16`        (little-endian Rocker command TLV type, e.g. `7` = `FLOW_ADD`; `0` is invalid)
/// - `[2..4]` `table_id: u16`        (little-endian OF-DPA pipeline table ID, e.g. `0`, `10`, `60`)
/// - `[4..8]` `out_bogus_magic: u32` (little-endian `BOGUS_REG` DMA probe verification signature)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RockerOfdpaProbeWire {
    pub cmd_type: u16,
    pub table_id: u16,
    pub out_bogus_magic: u32,
}

impl RockerOfdpaProbeWire {
    pub const SIZE: usize = ROCKER_OFDPA_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            cmd_type: 0,
            table_id: 0,
            out_bogus_magic: 0,
        }
    }

    #[inline]
    pub const fn new(cmd_type: u16, table_id: u16, out_bogus_magic: u32) -> Self {
        Self {
            cmd_type,
            table_id,
            out_bogus_magic,
        }
    }

    #[inline]
    pub const fn new_req(cmd_type: u16, table_id: u16) -> Self {
        Self {
            cmd_type,
            table_id,
            out_bogus_magic: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ROCKER_OFDPA_PROBE_WIRE_LEN] {
        let mut out = [0u8; ROCKER_OFDPA_PROBE_WIRE_LEN];
        out[0..2].copy_from_slice(&self.cmd_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.table_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_bogus_magic.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ROCKER_OFDPA_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            cmd_type: u16::from_le_bytes([raw[0], raw[1]]),
            table_id: u16::from_le_bytes([raw[2], raw[3]]),
            out_bogus_magic: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 245]`
/// (`kern.pci_rocker_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciRockerBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub phys_ports: u32,
    pub bogus_magic: u32,
    pub switch_id: u64,
    pub info_queries: u64,
    pub ofdpa_probes: u64,
}

impl Default for PciRockerBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciRockerBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: ROCKER_VTD_DOMAIN_ID,
            phys_ports: ROCKER_DEFAULT_PHYS_PORTS,
            bogus_magic: ROCKER_BOGUS_MAGIC,
            switch_id: ROCKER_DEFAULT_SWITCH_ID,
            info_queries: 0,
            ofdpa_probes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} ports={} magic=0x{:08x} switch_id=0x{:016x} info_queries={} ofdpa_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.phys_ports,
            self.bogus_magic,
            self.switch_id,
            self.info_queries,
            self.ofdpa_probes,
            seqlock_seq,
        )
    }
}
