#![forbid(unsafe_code)]

//! Stage M140 (`v27.0.0` Major Architecture GA — 140th Milestone & 28 Intel VT-d IOMMU Domains!)
//! — Apple `DriverKit` User-Space Driver Runtime (`/dev/dext`) Constants, `IOUserServer` Check-In
//! RPC Sandbox Constants, `IOMemoryDescriptor` / `IODMACommand` VT-d W^X User-Space DMA Flags,
//! `IOReporter` Telemetry Channel Identifiers, `/dev/dext` Darwin `ioctl` Commands
//! (`0xC010_4B01`..`0x8004_4B04`), and Fixed-Size Little-Endian Wire Codecs.

/// VFS character device path for the Apple `DriverKit` user-space `.dext` runtime (`/dev/dext`).
pub const DEV_DEXT_PATH: &str = "/dev/dext";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.driverkit_dext_v27_summary` (`[1, 221]`).
pub const KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID: i32 = 221;

/// Alias for `KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID` (`221`).
pub const CTL_KERN_DRIVERKIT_DEXT_V27_SUMMARY: i32 = KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID;

/// Stage M140 (`Phase XXVIII`) Major Architecture GA release tag (`"v27.0.0"`).
pub const RXNU_V27_RELEASE_TAG: &str = "v27.0.0";

/// Cumulative completed RXNU milestone count at `v27.0.0` GA (`140`).
pub const RXNU_V27_MILESTONE_COUNT: u32 = 140;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v27.0.0` GA (`28`).
pub const RXNU_V27_VTD_DOMAINS: u32 = 28;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v27.0.0` GA (`455`).
pub const RXNU_V27_BSD_SYSCALL_PARITY: u32 = 455;

/// `IODMACommand` / VT-d user-space DMA read permission (`device -> memory` / readable IOVA, `1 << 0`).
pub const DEXT_DMA_DIR_READ: u32 = 1 << 0;

/// `IODMACommand` / VT-d user-space DMA write permission (`memory -> device` / writable IOVA, `1 << 1`).
pub const DEXT_DMA_DIR_WRITE: u32 = 1 << 1;

/// Framekernel W^X guard flag: executable DMA mappings are strictly forbidden (`1 << 2` -> `EACCES`).
pub const DEXT_DMA_EXEC_FORBIDDEN: u32 = 1 << 2;

/// Combined valid non-executable `DEXT_DMA_DIR_*` direction bitmask (`0x3`).
pub const DEXT_DMA_VALID_RW_MASK: u32 = DEXT_DMA_DIR_READ | DEXT_DMA_DIR_WRITE;

/// Standard 4 KiB VT-d IOMMU page size (`4096`), offset mask (`0xFFF`), and non-null UVA floor (`0x1000`).
pub const DEXT_PAGE_SIZE: u64 = 4096;
pub const DEXT_PAGE_OFFSET_MASK: u64 = 0xFFF;
pub const DEXT_MIN_USER_VA: u64 = 0x1000;

/// Base Intel VT-d IOVA aperture assigned to isolated user-space `.dext` DMA windows (`0x5000_0000`).
pub const DEXT_USER_IOVA_BASE: u64 = 0x0000_0000_5000_0000;

/// Maximum concurrent `IOUserServer` instances active across the kernel (`16`).
pub const DEXT_MAX_SERVERS: usize = 16;

/// Maximum 4 KiB DMA pages simultaneously pinned by a single `IOUserServer` (`512` pages = `2 MiB`).
pub const DEXT_MAX_PINNED_PAGES_PER_SERVER: u64 = 512;

/// High-16-bit deterministic `IOUserServer` Mach RPC tag derivation prefix (`0xDE70_0000`).
pub const DEXT_RPC_TAG_PREFIX: u32 = 0xDE70_0000;

/// Apple `IOReporter` channel format flags and canonical `.dext` telemetry channel IDs (`>= 1`).
pub const IOREPORT_FORMAT_SIMPLE: u32 = 1 << 0;
pub const IOREPORT_FORMAT_STATE: u32 = 1 << 1;
pub const IOREPORT_FORMAT_HISTOGRAM: u32 = 1 << 2;
pub const IOREPORT_CHANNEL_RX_PACKETS: u32 = 1;
pub const IOREPORT_CHANNEL_TX_PACKETS: u32 = 2;
pub const IOREPORT_CHANNEL_DMA_COMPLETIONS: u32 = 3;
pub const IOREPORT_CHANNEL_IRQ_EVENTS: u32 = 4;

/// Fixed wire payload byte lengths for `/dev/dext` Darwin `ioctl` commands.
pub const DEXT_SERVER_CHECKIN_WIRE_LEN: usize = 16;
pub const DEXT_DMA_PIN_WIRE_LEN: usize = 32;
pub const DEXT_IOREPORT_WIRE_LEN: usize = 24;
pub const DEXT_SERVER_TEARDOWN_WIRE_LEN: usize = 4;

/// Darwin `ioctl` `_IOWR('K', 1, DextServerCheckinWire)` (`16` bytes): checks in a root `.dext` `IOUserServer`.
pub const DEXT_IOC_SERVER_CHECKIN: u64 = 0xC010_4B01;

/// Darwin `ioctl` `_IOWR('K', 2, DextDmaPinWire)` (`32` bytes): pins a W^X-checked user-space VT-d DMA IOVA window.
pub const DEXT_IOC_PIN_DMA_IOVA: u64 = 0xC020_4B02;

/// Darwin `ioctl` `_IOWR('K', 3, DextIoReportWire)` (`24` bytes): accumulates an `IOReporter` channel counter sample.
pub const DEXT_IOC_EMIT_IOREPORT: u64 = 0xC018_4B03;

/// Darwin `ioctl` `_IOW('K', 4, u32)` (`4` bytes): unpins DMA windows, flushes IOTLB, and tears down `server_id`.
pub const DEXT_IOC_SERVER_TEARDOWN: u64 = 0x8004_4B04;

/// 16-byte wire payload for `DEXT_IOC_SERVER_CHECKIN` (`0xC010_4B01`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DextServerCheckinWire {
    pub bundle_hash: u32,
    pub vtd_domain_hint: u32,
    pub out_server_id: u32,
    pub out_rpc_tag: u32,
}

impl DextServerCheckinWire {
    pub const SIZE: usize = DEXT_SERVER_CHECKIN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            bundle_hash: 0,
            vtd_domain_hint: 0,
            out_server_id: 0,
            out_rpc_tag: 0,
        }
    }

    #[inline]
    pub const fn new(bundle_hash: u32, vtd_domain_hint: u32) -> Self {
        Self {
            bundle_hash,
            vtd_domain_hint,
            out_server_id: 0,
            out_rpc_tag: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DEXT_SERVER_CHECKIN_WIRE_LEN] {
        let mut out = [0u8; DEXT_SERVER_CHECKIN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bundle_hash.to_le_bytes());
        out[4..8].copy_from_slice(&self.vtd_domain_hint.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_server_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_rpc_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DEXT_SERVER_CHECKIN_WIRE_LEN {
            return None;
        }
        Some(Self {
            bundle_hash: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            vtd_domain_hint: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_server_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_rpc_tag: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 32-byte wire payload for `DEXT_IOC_PIN_DMA_IOVA` (`0xC020_4B02`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DextDmaPinWire {
    pub server_id: u32,
    pub dma_flags: u32,
    pub uva: u64,
    pub size_bytes: u64,
    pub out_iova: u64,
}

impl DextDmaPinWire {
    pub const SIZE: usize = DEXT_DMA_PIN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            server_id: 0,
            dma_flags: 0,
            uva: 0,
            size_bytes: 0,
            out_iova: 0,
        }
    }

    #[inline]
    pub const fn new(server_id: u32, dma_flags: u32, uva: u64, size_bytes: u64) -> Self {
        Self {
            server_id,
            dma_flags,
            uva,
            size_bytes,
            out_iova: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DEXT_DMA_PIN_WIRE_LEN] {
        let mut out = [0u8; DEXT_DMA_PIN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.server_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.dma_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.uva.to_le_bytes());
        out[16..24].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_iova.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DEXT_DMA_PIN_WIRE_LEN {
            return None;
        }
        Some(Self {
            server_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            dma_flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            uva: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            size_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_iova: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 24-byte wire payload for `DEXT_IOC_EMIT_IOREPORT` (`0xC018_4B03`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DextIoReportWire {
    pub server_id: u32,
    pub channel_id: u32,
    pub delta_value: u64,
    pub out_total_value: u64,
}

impl DextIoReportWire {
    pub const SIZE: usize = DEXT_IOREPORT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            server_id: 0,
            channel_id: 0,
            delta_value: 0,
            out_total_value: 0,
        }
    }

    #[inline]
    pub const fn new(server_id: u32, channel_id: u32, delta_value: u64) -> Self {
        Self {
            server_id,
            channel_id,
            delta_value,
            out_total_value: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DEXT_IOREPORT_WIRE_LEN] {
        let mut out = [0u8; DEXT_IOREPORT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.server_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.channel_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.delta_value.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_total_value.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DEXT_IOREPORT_WIRE_LEN {
            return None;
        }
        Some(Self {
            server_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            channel_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            delta_value: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_total_value: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
