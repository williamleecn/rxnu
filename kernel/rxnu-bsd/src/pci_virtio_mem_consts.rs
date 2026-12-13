#![forbid(unsafe_code)]

//! Stage M179 (`v34.4.0`, Phase XXXVI) — BSD `/dev/vmem0` VirtIO 1.2 §5.15 Hotplug Memory
//! Expander (`virtio-mem-pci`, `1af4:1058`, Secondary PCIe Bus `03:00.0` behind `00:1e.2`
//! `pcie-root-port` `rp3`, Intel VT-d Domain `36`, `IOVA = 0x4D00_0000`) Device Introspection &
//! Sub-Block Plug/Unplug/State Probe Character Device `ioctl` Constants (`0x4028_4D01`,
//! `0xC020_4D02`), `VirtioMemInfoWire` (`40B`) & `VirtioMemPlugProbeWire` (`32B`) Codecs, and
//! `sysctl kern.pci_virtio_mem_summary` (`[1, 260]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the VirtIO 1.2 §5.15 hotplug memory expander `/dev/vmem0`.
pub const DEV_VMEM0_PATH: &str = "/dev/vmem0";

/// `sysctl` MIB leaf OID for `kern.pci_virtio_mem_summary` (`[CTL_KERN = 1, 260]`).
pub const KERN_PCI_VIRTIO_MEM_SUMMARY_OID: i32 = 260;
pub const CTL_KERN_PCI_VIRTIO_MEM_SUMMARY: i32 = KERN_PCI_VIRTIO_MEM_SUMMARY_OID;

/// Red Hat / OASIS VirtIO 1.2 §5.15 Modern `virtio-mem-pci` Vendor & Device IDs (`1af4:1058`).
pub const VMEM_BSD_VENDOR_ID: u16 = 0x1AF4;
pub const VMEM_BSD_DEVICE_ID: u16 = 0x1058;
pub const VMEM_VENDOR_ID: u16 = VMEM_BSD_VENDOR_ID;
pub const VMEM_DEVICE_ID: u16 = VMEM_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`36`), Secondary PCIe Bus (`3`, `03:00.0` behind `00:1e.2` `rp3`),
/// and Bus-Master DMA IOVA base (`0x4D00_0000`) for `/dev/vmem0`.
pub const VMEM_VTD_DOMAIN_ID: u16 = 36;
pub const VMEM_SECONDARY_BUS_DEFAULT: u8 = 3;
pub const VMEM_DMA_IOVA_BASE_DEFAULT: u64 = 0x4D00_0000;
pub const VMEM_DMA_IOVA_BASE: u64 = VMEM_DMA_IOVA_BASE_DEFAULT;

/// Default VirtIO-mem hotplug region base guest physical address (`4 GiB` = `0x0000_0001_0000_0000`),
/// region span (`64 MiB` = `0x0400_0000`, `32` sub-blocks), sub-block granularity (`2 MiB` =
/// `0x0020_0000` = `2048 KiB`), and initial hypervisor target quota (`16 MiB` = `0x0100_0000`).
pub const VMEM_REGION_BASE_PA_DEFAULT: u64 = 0x0000_0001_0000_0000;
pub const VMEM_REGION_SIZE_BYTES_DEFAULT: u64 = 0x0400_0000;
pub const VMEM_BLOCK_SIZE_BYTES_DEFAULT: u32 = 0x0020_0000;
pub const VMEM_REQUESTED_BYTES_DEFAULT: u64 = 0x0100_0000;
pub const VMEM_MAX_SUBBLOCKS: u32 = 32;

/// VirtIO 1.2 §5.15.6.1 `virtio_mem_req` request type opcodes.
pub const VIRTIO_MEM_REQ_PLUG: u16 = 0;
pub const VIRTIO_MEM_REQ_UNPLUG: u16 = 1;
pub const VIRTIO_MEM_REQ_UNPLUG_ALL: u16 = 2;
pub const VIRTIO_MEM_REQ_STATE: u16 = 3;

/// VirtIO 1.2 §5.15.6.1 `virtio_mem_resp` response status and range state codes.
pub const VIRTIO_MEM_RESP_ACK: u32 = 0;
pub const VIRTIO_MEM_RESP_NACK: u32 = 1;
pub const VIRTIO_MEM_RESP_BUSY: u32 = 2;
pub const VIRTIO_MEM_RESP_ERROR: u32 = 3;

pub const VIRTIO_MEM_STATE_PLUGGED: u32 = 0;
pub const VIRTIO_MEM_STATE_UNPLUGGED: u32 = 1;
pub const VIRTIO_MEM_STATE_MIXED: u32 = 2;

/// Fixed wire payload byte lengths for `/dev/vmem0` Darwin `ioctl` commands.
pub const VMEM_INFO_WIRE_LEN: usize = 40;
pub const VMEM_PLUG_PROBE_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOR('M', 1, VirtioMemInfoWire)` (`40` bytes): queries VirtIO-mem (`1af4:1058`)
/// PCI IDs, Intel VT-d domain (`36`), secondary PCIe bus (`3`), hardware online state, hotplug
/// region base PA (`0x1_0000_0000`), region size (`64 MiB`), block size (`2 MiB`), plugged MiB,
/// and VT-d DMA IOVA base (`0x4D00_0000`).
pub const VMEM_IOC_GET_INFO: u64 = 0x4028_4D01;

/// Darwin `ioctl` `_IOWR('M', 2, VirtioMemPlugProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) VirtIO-mem `PLUG` / `UNPLUG` / `UNPLUG_ALL` / `STATE` virtqueue request probe.
pub const VMEM_IOC_PLUG_PROBE: u64 = 0xC020_4D02;

/// 40-byte wire payload returned by `ioctl(fd, VMEM_IOC_GET_INFO, &mut info)` (`0x4028_4D01`):
/// - `[0..2]`   `vendor_id: u16`         (little-endian PCI vendor ID, `0x1AF4` Red Hat VirtIO)
/// - `[2..4]`   `device_id: u16`         (little-endian PCI device ID, `0x1058` `virtio-mem-pci`)
/// - `[4..6]`   `vtd_domain: u16`        (little-endian Intel VT-d domain ID, `36`)
/// - `[6]`      `pci_bus: u8`            (secondary PCIe bus behind `00:1e.2` `rp3`, default `3`)
/// - `[7]`      `hw_online: u8`          (PCI hardware/hook presence `0` or `1`)
/// - `[8..16]`  `region_base_pa: u64`    (little-endian hotplug base PA, default `0x1_0000_0000`)
/// - `[16..24]` `region_size_bytes: u64` (little-endian hotplug region span, default `0x0400_0000`)
/// - `[24..28]` `block_size_bytes: u32`  (little-endian sub-block bytes, default `0x0020_0000`)
/// - `[28..32]` `plugged_mb: u32`        (little-endian currently plugged MiB)
/// - `[32..40]` `dma_iova_base: u64`     (little-endian VT-d DMA IOVA base, default `0x4D00_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioMemInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub block_size_bytes: u32,
    pub plugged_mb: u32,
    pub dma_iova_base: u64,
}

const _: () = assert!(core::mem::size_of::<VirtioMemInfoWire>() == VMEM_INFO_WIRE_LEN);

impl VirtioMemInfoWire {
    pub const SIZE: usize = VMEM_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vendor_id: 0,
            device_id: 0,
            vtd_domain: 0,
            pci_bus: 0,
            hw_online: 0,
            region_base_pa: 0,
            region_size_bytes: 0,
            block_size_bytes: 0,
            plugged_mb: 0,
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
        region_base_pa: u64,
        region_size_bytes: u64,
        block_size_bytes: u32,
        plugged_mb: u32,
        dma_iova_base: u64,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            vtd_domain,
            pci_bus,
            hw_online,
            region_base_pa,
            region_size_bytes,
            block_size_bytes,
            plugged_mb,
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMEM_INFO_WIRE_LEN] {
        let mut out = [0u8; VMEM_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..16].copy_from_slice(&self.region_base_pa.to_le_bytes());
        out[16..24].copy_from_slice(&self.region_size_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.block_size_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.plugged_mb.to_le_bytes());
        out[32..40].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMEM_INFO_WIRE_LEN {
            return None;
        }
        Some(Self {
            vendor_id: u16::from_le_bytes([raw[0], raw[1]]),
            device_id: u16::from_le_bytes([raw[2], raw[3]]),
            vtd_domain: u16::from_le_bytes([raw[4], raw[5]]),
            pci_bus: raw[6],
            hw_online: raw[7],
            region_base_pa: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            region_size_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            block_size_bytes: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            plugged_mb: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            dma_iova_base: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, VMEM_IOC_PLUG_PROBE, &mut req)`
/// (`0xC020_4D02`):
/// - `[0..2]`   `req_type: u16`            (`0`=`PLUG`, `1`=`UNPLUG`, `2`=`UNPLUG_ALL`, `3`=`STATE`)
/// - `[2..4]`   `nb_blocks: u16`           (sub-block count `1..=32` for `req_type != 2`)
/// - `[4..8]`   `block_offset_idx: u32`    (starting sub-block index `< 32`)
/// - `[8..12]`  `out_resp_type: u32`       (VirtIO-mem response code, `0` = `VIRTIO_MEM_RESP_ACK`)
/// - `[12..16]` `out_state: u32`           (`0`=`PLUGGED`, `1`=`UNPLUGGED`, `2`=`MIXED`)
/// - `[16..24]` `out_plugged_bytes: u64`   (total plugged bytes across the 64 MiB region)
/// - `[24..32]` `out_requested_bytes: u64` (hypervisor target quota bytes, default `16 MiB`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioMemPlugProbeWire {
    pub req_type: u16,
    pub nb_blocks: u16,
    pub block_offset_idx: u32,
    pub out_resp_type: u32,
    pub out_state: u32,
    pub out_plugged_bytes: u64,
    pub out_requested_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<VirtioMemPlugProbeWire>() == VMEM_PLUG_PROBE_WIRE_LEN);

impl VirtioMemPlugProbeWire {
    pub const SIZE: usize = VMEM_PLUG_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            req_type: 0,
            nb_blocks: 0,
            block_offset_idx: 0,
            out_resp_type: 0,
            out_state: 0,
            out_plugged_bytes: 0,
            out_requested_bytes: 0,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        req_type: u16,
        nb_blocks: u16,
        block_offset_idx: u32,
        out_resp_type: u32,
        out_state: u32,
        out_plugged_bytes: u64,
        out_requested_bytes: u64,
    ) -> Self {
        Self {
            req_type,
            nb_blocks,
            block_offset_idx,
            out_resp_type,
            out_state,
            out_plugged_bytes,
            out_requested_bytes,
        }
    }

    #[inline]
    pub const fn new_req(req_type: u16, nb_blocks: u16, block_offset_idx: u32) -> Self {
        Self {
            req_type,
            nb_blocks,
            block_offset_idx,
            out_resp_type: 0,
            out_state: 0,
            out_plugged_bytes: 0,
            out_requested_bytes: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VMEM_PLUG_PROBE_WIRE_LEN] {
        let mut out = [0u8; VMEM_PLUG_PROBE_WIRE_LEN];
        out[0..2].copy_from_slice(&self.req_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.nb_blocks.to_le_bytes());
        out[4..8].copy_from_slice(&self.block_offset_idx.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_resp_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_state.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_plugged_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_requested_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VMEM_PLUG_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            req_type: u16::from_le_bytes([raw[0], raw[1]]),
            nb_blocks: u16::from_le_bytes([raw[2], raw[3]]),
            block_offset_idx: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_resp_type: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_state: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_plugged_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_requested_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 260]`
/// (`kern.pci_virtio_mem_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciVirtioMemBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub block_size_bytes: u32,
    pub plugged_mb: u32,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub plug_probes: u64,
}

impl Default for PciVirtioMemBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciVirtioMemBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: VMEM_VTD_DOMAIN_ID,
            pci_bus: VMEM_SECONDARY_BUS_DEFAULT,
            region_base_pa: VMEM_REGION_BASE_PA_DEFAULT,
            region_size_bytes: VMEM_REGION_SIZE_BYTES_DEFAULT,
            block_size_bytes: VMEM_BLOCK_SIZE_BYTES_DEFAULT,
            plugged_mb: 0,
            dma_iova_base: VMEM_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            plug_probes: 0,
        }
    }

    #[inline]
    pub const fn region_mb(&self) -> u32 {
        (self.region_size_bytes / (1024 * 1024)) as u32
    }

    #[inline]
    pub const fn block_kb(&self) -> u32 {
        self.block_size_bytes / 1024
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} region_mb={} block_kb={} plugged_mb={} info_queries={} plug_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.region_mb(),
            self.block_kb(),
            self.plugged_mb,
            self.info_queries,
            self.plug_probes,
            seqlock_seq,
        )
    }
}
