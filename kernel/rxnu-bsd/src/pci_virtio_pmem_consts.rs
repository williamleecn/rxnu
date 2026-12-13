#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — BSD `/dev/vpmem0` VirtIO 1.2 §5.13 Persistent Memory
//! (`virtio-pmem-pci`, `1af4:105b`, Secondary PCIe Bus `04:00.0` behind `00:1e.3`
//! `pcie-root-port` `rp4`, Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`) Device Introspection &
//! DAX Persistent Window Flush Virtqueue Probe Character Device `ioctl` Constants (`0x4020_5001`,
//! `0xC020_5002`), `VirtioPmemInfoWire` (`32B`) & `VirtioPmemFlushProbeWire` (`32B`) Codecs, and
//! `sysctl kern.pci_virtio_pmem_summary` (`[1, 265]`) Lock-Free `SeqLock` Telemetry.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the VirtIO 1.2 §5.13 persistent memory device `/dev/vpmem0`.
pub const DEV_VPMEM0_PATH: &str = "/dev/vpmem0";

/// `sysctl` MIB leaf OID for `kern.pci_virtio_pmem_summary` (`[CTL_KERN = 1, 265]`).
pub const KERN_PCI_VIRTIO_PMEM_SUMMARY_OID: i32 = 265;
pub const CTL_KERN_PCI_VIRTIO_PMEM_SUMMARY: i32 = KERN_PCI_VIRTIO_PMEM_SUMMARY_OID;

/// Red Hat / OASIS VirtIO 1.2 §5.13 Modern `virtio-pmem-pci` Vendor & Device IDs (`1af4:105b`).
pub const VPMEM_BSD_VENDOR_ID: u16 = 0x1AF4;
pub const VPMEM_BSD_DEVICE_ID: u16 = 0x105B;
pub const VPMEM_VENDOR_ID: u16 = VPMEM_BSD_VENDOR_ID;
pub const VPMEM_DEVICE_ID: u16 = VPMEM_BSD_DEVICE_ID;

/// Intel VT-d IOMMU Domain ID (`37`), Secondary PCIe Bus (`4`, `04:00.0` behind `00:1e.3` `rp4`),
/// and Bus-Master DMA IOVA base (`0x4E00_0000`) for `/dev/vpmem0`.
pub const VPMEM_VTD_DOMAIN_ID: u16 = 37;
pub const VPMEM_SECONDARY_BUS_DEFAULT: u8 = 4;
pub const VPMEM_DMA_IOVA_BASE_DEFAULT: u64 = 0x4E00_0000;
pub const VPMEM_DMA_IOVA_BASE: u64 = VPMEM_DMA_IOVA_BASE_DEFAULT;

/// Default VirtIO-pmem DAX persistent memory region base guest physical address
/// (`4 GiB + 64 MiB` = `0x0000_0001_0400_0000`) and region span (`64 MiB` = `0x0400_0000` =
/// `16,384` 4-KiB pages).
pub const VPMEM_REGION_BASE_PA_DEFAULT: u64 = 0x0000_0001_0400_0000;
pub const VPMEM_REGION_SIZE_BYTES_DEFAULT: u64 = 0x0400_0000;
pub const VPMEM_PAGE_SIZE_BYTES: u32 = 4096;
pub const VPMEM_MAX_WINDOW_4K_PAGES: u32 = 16_384;

/// Bounded capacity (`64` entries) of the deterministic `(window_offset_4k, u64)` simulated
/// persistent cache table used when no live hardware flush probe callback is registered.
pub const VPMEM_SIM_CACHE_SLOTS: usize = 64;

/// VirtIO 1.2 §5.13.6.1 `virtio_pmem_req` request type and `virtio_pmem_resp` return status.
pub const VIRTIO_PMEM_REQ_TYPE_FLUSH: u32 = 0;
pub const VIRTIO_PMEM_FLUSH_RET_OK: u32 = 0;

/// Fixed wire payload byte lengths for `/dev/vpmem0` Darwin `ioctl` commands.
pub const VPMEM_INFO_WIRE_LEN: usize = 32;
pub const VPMEM_FLUSH_PROBE_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOR('P', 1, VirtioPmemInfoWire)` (`32` bytes): queries VirtIO-pmem
/// (`1af4:105b`) PCI IDs, Intel VT-d domain (`37`), secondary PCIe bus (`4`), hardware online
/// state, DAX persistent region base PA (`0x1_0400_0000`), region size (`64 MiB`), and VT-d DMA
/// IOVA base (`0x4E00_0000`).
pub const VPMEM_IOC_GET_INFO: u64 = 0x4020_5001;

/// Darwin `ioctl` `_IOWR('P', 2, VirtioPmemFlushProbeWire)` (`32` bytes): superuser-gated
/// (`euid == 0`) VirtIO-pmem `VIRTIO_PMEM_REQ_TYPE_FLUSH` (`0`) DAX persistent window write +
/// `req_vq` flush probe.
pub const VPMEM_IOC_FLUSH_PROBE: u64 = 0xC020_5002;

/// 32-byte wire payload returned by `ioctl(fd, VPMEM_IOC_GET_INFO, &mut info)` (`0x4020_5001`):
/// - `[0..2]`   `vendor_id: u16`         (little-endian PCI vendor ID, `0x1AF4` Red Hat VirtIO)
/// - `[2..4]`   `device_id: u16`         (little-endian PCI device ID, `0x105B` `virtio-pmem-pci`)
/// - `[4..6]`   `vtd_domain: u16`        (little-endian Intel VT-d domain ID, `37`)
/// - `[6]`      `pci_bus: u8`            (secondary PCIe bus behind `00:1e.3` `rp4`, default `4`)
/// - `[7]`      `hw_online: u8`          (PCI hardware/hook presence `0` or `1`)
/// - `[8..16]`  `region_base_pa: u64`    (little-endian DAX region base PA, default `0x1_0400_0000`)
/// - `[16..24]` `region_size_bytes: u64` (little-endian DAX region span, default `0x0400_0000`)
/// - `[24..32]` `dma_iova_base: u64`     (little-endian VT-d DMA IOVA base, default `0x4E00_0000`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioPmemInfoWire {
    pub vendor_id: u16,
    pub device_id: u16,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub hw_online: u8,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub dma_iova_base: u64,
}

const _: () = assert!(core::mem::size_of::<VirtioPmemInfoWire>() == VPMEM_INFO_WIRE_LEN);

impl VirtioPmemInfoWire {
    pub const SIZE: usize = VPMEM_INFO_WIRE_LEN;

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
            dma_iova_base,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VPMEM_INFO_WIRE_LEN] {
        let mut out = [0u8; VPMEM_INFO_WIRE_LEN];
        out[0..2].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.device_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6] = self.pci_bus;
        out[7] = self.hw_online;
        out[8..16].copy_from_slice(&self.region_base_pa.to_le_bytes());
        out[16..24].copy_from_slice(&self.region_size_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.dma_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VPMEM_INFO_WIRE_LEN {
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
            dma_iova_base: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 32-byte wire payload transferred by `ioctl(fd, VPMEM_IOC_FLUSH_PROBE, &mut req)`
/// (`0xC020_5002`):
/// - `[0..4]`   `op: u32`                    (`0` = `VIRTIO_PMEM_REQ_TYPE_FLUSH`)
/// - `[4..8]`   `window_offset_4k: u32`      (4-KiB DAX page index `< 16384`)
/// - `[8..16]`  `write_pattern: u64`         (64-bit persistent probe pattern to store & flush)
/// - `[16..20]` `out_flush_ret: u32`         (VirtIO-pmem flush return code, `0` = `OK`)
/// - `[20..24]` `out_flushes_completed: u32` (cumulative completed virtqueue flush count)
/// - `[24..32]` `out_readback_pattern: u64`  (64-bit pattern read back after flush completion)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioPmemFlushProbeWire {
    pub op: u32,
    pub window_offset_4k: u32,
    pub write_pattern: u64,
    pub out_flush_ret: u32,
    pub out_flushes_completed: u32,
    pub out_readback_pattern: u64,
}

const _: () = assert!(core::mem::size_of::<VirtioPmemFlushProbeWire>() == VPMEM_FLUSH_PROBE_WIRE_LEN);

impl VirtioPmemFlushProbeWire {
    pub const SIZE: usize = VPMEM_FLUSH_PROBE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            window_offset_4k: 0,
            write_pattern: 0,
            out_flush_ret: 0,
            out_flushes_completed: 0,
            out_readback_pattern: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        window_offset_4k: u32,
        write_pattern: u64,
        out_flush_ret: u32,
        out_flushes_completed: u32,
        out_readback_pattern: u64,
    ) -> Self {
        Self {
            op,
            window_offset_4k,
            write_pattern,
            out_flush_ret,
            out_flushes_completed,
            out_readback_pattern,
        }
    }

    #[inline]
    pub const fn new_req(op: u32, window_offset_4k: u32, write_pattern: u64) -> Self {
        Self {
            op,
            window_offset_4k,
            write_pattern,
            out_flush_ret: 0,
            out_flushes_completed: 0,
            out_readback_pattern: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VPMEM_FLUSH_PROBE_WIRE_LEN] {
        let mut out = [0u8; VPMEM_FLUSH_PROBE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.window_offset_4k.to_le_bytes());
        out[8..16].copy_from_slice(&self.write_pattern.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_flush_ret.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_flushes_completed.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_readback_pattern.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VPMEM_FLUSH_PROBE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            window_offset_4k: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            write_pattern: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_flush_ret: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_flushes_completed: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_readback_pattern: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 265]`
/// (`kern.pci_virtio_pmem_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciVirtioPmemBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub pci_bus: u8,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub dma_iova_base: u64,
    pub info_queries: u64,
    pub flush_probes: u64,
}

impl Default for PciVirtioPmemBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PciVirtioPmemBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: VPMEM_VTD_DOMAIN_ID,
            pci_bus: VPMEM_SECONDARY_BUS_DEFAULT,
            region_base_pa: VPMEM_REGION_BASE_PA_DEFAULT,
            region_size_bytes: VPMEM_REGION_SIZE_BYTES_DEFAULT,
            dma_iova_base: VPMEM_DMA_IOVA_BASE_DEFAULT,
            info_queries: 0,
            flush_probes: 0,
        }
    }

    #[inline]
    pub const fn region_mb(&self) -> u32 {
        (self.region_size_bytes / (1024 * 1024)) as u32
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} pci_bus={} region_mb={} info_queries={} flush_probes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.pci_bus,
            self.region_mb(),
            self.info_queries,
            self.flush_probes,
            seqlock_seq,
        )
    }
}
