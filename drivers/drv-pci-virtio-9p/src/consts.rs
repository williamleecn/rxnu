#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — Secondary PCIe `Bus 8` (`08:00.0` behind `00:1e.7`
//! `pcie-root-port` `rp8` `1b36:000c`, completing the full 8-function root-port cluster
//! `00:1e.0..00:1e.7`) OASIS VirtIO 1.2 Shared `9P2000.L` IPC Tag RPC Transport Controller
//! (`virtio-9p-pci` `1af4:1049`, Darwin `AppleVirtIO9PTransport`, pure Modern `BAR4` `16 KiB`
//! 64-bit MMIO + `BAR1` `4 KiB` MSI-X + Split Virtqueue `0` `9P2000.L` RPC DMA under Intel VT-d
//! Domain `41`, `SID = 0x0800`, `IOVA = 0x5200_0000`) Constants, Wire Codecs, and Telemetry.

/// Red Hat / OASIS VirtIO PCI Vendor ID & Modern `virtio-9p-pci` Device ID (`1af4:1049`).
pub const PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const VIRTIO_9P_PCI_VENDOR_ID: u16 = PCI_VENDOR_ID;
pub const VIRTIO_9P_PCI_DEVICE_ID: u16 = 0x1049;
pub const VIRTIO_9P_PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_9P_PCI_SUBSYSTEM_ID: u16 = 0x1100;
pub const VIRTIO_9P_PCI_CLASS: u8 = 0x00;
pub const VIRTIO_9P_PCI_SUBCLASS: u8 = 0x02;
pub const VIRTIO_9P_PCI_PROG_IF: u8 = 0x00;
pub const VIRTIO_9P_PCI_REVISION_ID: u8 = 0x01;

/// Red Hat / QEMU `pcie-root-port` (`1b36:000c`) hosting Secondary `Bus 8` at `00:1e.7` (`rp8`).
pub const PCIE_ROOT_PORT_VENDOR_ID: u16 = 0x1B36;
pub const PCIE_ROOT_PORT_DEVICE_ID: u16 = 0x000C;
pub const PCIE_ROOT_PORT_DEFAULT_DEV: u8 = 0x1E;
pub const PCIE_ROOT_PORT_RP8_FUNC: u8 = 0x07;
pub const PCIE_ROOT_PORT_CLUSTER_FUNCTIONS: usize = 8;
pub const VIRTIO_9P_SECONDARY_BUS_DEFAULT: u8 = 8;
pub const VIRTIO_9P_DEFAULT_PCI_SID: u16 = 0x0800;

/// PCIe Extended Capabilities (`AER = 0x0001` at `0x100`, `ATS = 0x000F` at `0x148` on QEMU 7.2.22).
pub const PCI_EXT_CAP_OFFSET_START: usize = 0x0100;
pub const PCI_EXT_CAP_MAX_HOPS: usize = 32;
pub const PCI_EXT_CAP_ID_AER: u16 = 0x0001;
pub const PCI_EXT_CAP_ID_ATS: u16 = 0x000F;
pub const VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT: u16 = 0x0100;
pub const VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT: u16 = 0x0148;

/// Isolated Intel VT-d IOMMU Domain ID (`Domain 41`) and `16 KiB` (`4`-page) `DmaCoherent` layout.
pub const VTD_VIRTIO_9P_DOMAIN_ID: u16 = 41;
pub const VIRTIO_9P_VTD_DOMAIN_ID: u16 = VTD_VIRTIO_9P_DOMAIN_ID;
pub const VIRTIO_9P_DMA_IOVA_BASE: u64 = 0x0000_0000_5200_0000;
pub const VIRTIO_9P_DMA_PAGE_BYTES: usize = 4096;
pub const VIRTIO_9P_DMA_PAGES: usize = 4;
pub const VIRTIO_9P_DMA_REGION_BYTES: usize = VIRTIO_9P_DMA_PAGE_BYTES * VIRTIO_9P_DMA_PAGES;

pub const VIRTIO_9P_DMA_DESC_PAGE_IDX: usize = 0;
pub const VIRTIO_9P_DMA_AVAIL_PAGE_IDX: usize = 1;
pub const VIRTIO_9P_DMA_USED_PAGE_IDX: usize = 2;
pub const VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX: usize = 3;

pub const VIRTIO_9P_DESC_DMA_IOVA: u64 = VIRTIO_9P_DMA_IOVA_BASE;
pub const VIRTIO_9P_AVAIL_DMA_IOVA: u64 = VIRTIO_9P_DMA_IOVA_BASE + 0x1000;
pub const VIRTIO_9P_USED_DMA_IOVA: u64 = VIRTIO_9P_DMA_IOVA_BASE + 0x2000;
pub const VIRTIO_9P_PAYLOAD_DMA_IOVA: u64 = VIRTIO_9P_DMA_IOVA_BASE + 0x3000;

/// Page `3` (`0x5200_3000`) `9P2000.L` Request (`+0x0000`), Response (`+0x0400`), & Config Mirror (`+0x0C00`).
pub const VIRTIO_9P_REQ_DMA_OFFSET: usize = 0x0000;
pub const VIRTIO_9P_REQ_MAX_BYTES: usize = 0x0400;
pub const VIRTIO_9P_RESP_DMA_OFFSET: usize = 0x0400;
pub const VIRTIO_9P_RESP_MAX_BYTES: usize = 0x0800;
pub const VIRTIO_9P_CFG_MIRROR_DMA_OFFSET: usize = 0x0C00;

pub const VIRTIO_9P_REQ_DMA_IOVA: u64 = VIRTIO_9P_PAYLOAD_DMA_IOVA + (VIRTIO_9P_REQ_DMA_OFFSET as u64);
pub const VIRTIO_9P_RESP_DMA_IOVA: u64 = VIRTIO_9P_PAYLOAD_DMA_IOVA + (VIRTIO_9P_RESP_DMA_OFFSET as u64);
pub const VIRTIO_9P_CFG_MIRROR_DMA_IOVA: u64 =
    VIRTIO_9P_PAYLOAD_DMA_IOVA + (VIRTIO_9P_CFG_MIRROR_DMA_OFFSET as u64);

/// Pure Modern MMIO BARs (`disable-legacy=on`: `BAR1` `4 KiB` MSI-X, `BAR4` `16 KiB` 64-bit MMIO).
pub const VIRTIO_9P_BAR1_MSIX_INDEX: usize = 1;
pub const VIRTIO_9P_BAR1_MSIX_BYTES: usize = 0x1000;
pub const VIRTIO_9P_BAR4_MMIO_INDEX: usize = 4;
pub const VIRTIO_9P_BAR4_MMIO_BYTES: usize = 0x4000;
pub const VIRTIO_9P_MIN_MMIO_BYTES: usize = 0x1000;

pub const VIRTIO_9P_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_9P_ISR_CFG_OFFSET: usize = 0x1000;
pub const VIRTIO_9P_DEVICE_CFG_OFFSET: usize = 0x2000;
pub const VIRTIO_9P_NOTIFY_CFG_OFFSET: usize = 0x3000;
pub const VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT: usize = 4;

/// Compact non-overlapping offsets for `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)`.
pub const VIRTIO_9P_COMPACT_4K_COMMON_CFG_OFFSET: usize = 0x0000;
pub const VIRTIO_9P_COMPACT_4K_ISR_CFG_OFFSET: usize = 0x0100;
pub const VIRTIO_9P_COMPACT_4K_DEVICE_CFG_OFFSET: usize = 0x0200;
pub const VIRTIO_9P_COMPACT_4K_NOTIFY_CFG_OFFSET: usize = 0x0300;
pub const VIRTIO_9P_NOTIFY_DOORBELL_IDLE: u16 = 0xFFFF;

/// VirtIO 1.2 `virtio_pci_common_cfg` register offsets (`BAR4 + 0x0000`).
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_MSIX: usize = 0x10;
pub const COMMON_CFG_NUMQ: usize = 0x12;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_CFGGEN: usize = 0x15;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_DESCHI: usize = 0x24;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_AVAILHI: usize = 0x2C;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;
pub const COMMON_CFG_Q_USEDHI: usize = 0x34;

/// VirtIO 1.2 Device Status & Feature bits (`VIRTIO_9P_F_MOUNT_TAG = 1 << 0`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
pub const VIRTIO_STATUS_FAILED: u8 = 128;

pub const VIRTIO_9P_F_MOUNT_TAG: u32 = 1 << 0;
pub const VIRTIO_F_INDIRECT_DESC_LO: u32 = 1 << 28;
pub const VIRTIO_F_EVENT_IDX_LO: u32 = 1 << 29;
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;
pub const VIRTIO_F_ORDER_PLATFORM_HI: u32 = 1 << 8;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;

pub const VIRTIO_9P_QEMU_DF0_DEFAULT: u32 =
    VIRTIO_9P_F_MOUNT_TAG | VIRTIO_F_INDIRECT_DESC_LO | VIRTIO_F_EVENT_IDX_LO;
pub const VIRTIO_9P_QEMU_DF1_DEFAULT: u32 =
    VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI | VIRTIO_F_ORDER_PLATFORM_HI;

/// Split Virtqueue `0` (`requests`) constants.
pub const VIRTIO_9P_VQ_REQUESTS: u16 = 0;
pub const VIRTIO_9P_QEMU_NUM_QUEUES: u16 = 1;
pub const VIRTIO_9P_QUEUE_SIZE_DEFAULT: u16 = 128;
pub const VIRTIO_9P_POLL_MAX_SPINS: usize = 2_000_000;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_FLAGS_OFF: usize = 0x000;
pub const VRING_AVAIL_IDX_OFF: usize = 0x002;
pub const VRING_AVAIL_RING_OFF: usize = 0x004;
pub const VRING_USED_FLAGS_OFF: usize = 0x000;
pub const VRING_USED_IDX_OFF: usize = 0x002;
pub const VRING_USED_RING_OFF: usize = 0x004;
pub const VRING_USED_ELEM_STRIDE: usize = 8;

/// `virtio_9p_config` (`BAR4 + 0x2000`): `[tag_len: u16 LE, mount_tag[0..tag_len]]`.
pub const VIRTIO_9P_CFG_TAG_LEN_OFFSET: usize = 0x00;
pub const VIRTIO_9P_CFG_TAG_BYTES_OFFSET: usize = 0x02;
pub const VIRTIO_9P_MOUNT_TAG_BUF_BYTES: usize = 16;
pub const VIRTIO_9P_CONFIG_MIRROR_BYTES: usize = 2 + VIRTIO_9P_MOUNT_TAG_BUF_BYTES;
pub const VIRTIO_9P_DEFAULT_MOUNT_TAG_STR: &str = "rxnu_ipc_tag00";
pub const VIRTIO_9P_DEFAULT_MOUNT_TAG_LEN: u8 = 14;
pub const VIRTIO_9P_DEFAULT_MOUNT_TAG_16B: [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES] =
    *b"rxnu_ipc_tag00\0\0";

/// Pure `9P2000.L` IPC Tag RPC Protocol Opcodes, Framing, and Limits (ZERO VFS/Storage Coupling).
pub const P9_HEADER_BYTES: usize = 7;
pub const P9_VERSION_STR: [u8; 8] = *b"9P2000.L";
pub const P9_VERSION_STR_LEN: u16 = 8;
pub const P9_TVERSION_WIRE_BYTES: usize = P9_HEADER_BYTES + 4 + 2 + 8;
pub const P9_TATTACH_EMPTY_WIRE_BYTES: usize = P9_HEADER_BYTES + 4 + 4 + 2 + 2 + 4;
pub const P9_RATTACH_WIRE_BYTES: usize = P9_HEADER_BYTES + 13;
pub const P9_TCLUNK_WIRE_BYTES: usize = P9_HEADER_BYTES + 4;
pub const P9_RCLUNK_WIRE_BYTES: usize = P9_HEADER_BYTES;
pub const P9_RLERROR_WIRE_BYTES: usize = P9_HEADER_BYTES + 4;

pub const P9_RLERROR: u8 = 7;
pub const P9_TVERSION: u8 = 100;
pub const P9_RVERSION: u8 = 101;
pub const P9_TATTACH: u8 = 104;
pub const P9_RATTACH: u8 = 105;
pub const P9_RERROR: u8 = 107;
pub const P9_TCLUNK: u8 = 120;
pub const P9_RCLUNK: u8 = 121;

pub const P9_NOTAG: u16 = 0xFFFF;
pub const P9_NOFID: u32 = 0xFFFF_FFFF;
pub const P9_DEFAULT_ROOT_FID: u32 = 1;
pub const P9_QTDIR: u8 = 0x80;
pub const P9_DEFAULT_ROOT_QID_PATH: u64 = 0x5258_4E55_0009_2040;

pub const P9_WIRE_MIN_MSIZE: u32 = 64;
pub const P9_QEMU_MIN_MSIZE: u32 = 4096;
pub const P9_DEFAULT_MSIZE: u32 = 8192;
pub const P9_MAX_REQUESTED_MSIZE: u32 = 1_048_576;

pub const VIRTIO_9P_PROBE_OP_TVERSION: u32 = 1;
pub const VIRTIO_9P_PROBE_OP_VERSION: u32 = VIRTIO_9P_PROBE_OP_TVERSION;
pub const VIRTIO_9P_PROBE_OP_ATTACH_CLUNK: u32 = 2;
pub const VIRTIO_9P_PROBE_OP_TATTACH_TCLUNK: u32 = VIRTIO_9P_PROBE_OP_ATTACH_CLUNK;

pub const FNV1A64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
pub const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01B3;

pub const IOREG_VIRTIO_9P_CLASS: &str = "AppleVirtIO9PTransport";
pub const IOREG_VIRTIO_9P_DRIVER_NAME: &str = "drv-pci-virtio-9p";
pub const IOREG_VIRTIO_9P_BUNDLE_ID: &str = "com.rxnu.driver.AppleVirtIO9PTransport";
pub const IOREG_VIRTIO_9P_TRANSPORT: &str = "PCIe-Bus8-VirtIO1.2-BAR4-9P2000.L-IPC";

/// `18`-byte mirror codec for OASIS VirtIO 1.2 §5.9.4 `virtio_9p_config` (`BAR4 + 0x2000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pConfigWire {
    pub tag_len: u16,
    pub mount_tag: [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
}

impl Default for Virtio9pConfigWire {
    fn default() -> Self {
        Self::qemu_default()
    }
}

impl Virtio9pConfigWire {
    pub const SIZE: usize = VIRTIO_9P_CONFIG_MIRROR_BYTES;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self {
            tag_len: VIRTIO_9P_DEFAULT_MOUNT_TAG_LEN as u16,
            mount_tag: VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        }
    }

    pub fn from_tag_bytes(raw_tag: &[u8]) -> Self {
        if raw_tag.is_empty() || raw_tag.iter().all(|&b| b == 0 || b == 0xFF) {
            return Self::qemu_default();
        }
        let mut buf = [0u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES];
        let take = raw_tag.len().min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
        let mut trimmed = 0usize;
        while trimmed < take && raw_tag[trimmed] != 0 {
            buf[trimmed] = raw_tag[trimmed];
            trimmed += 1;
        }
        if trimmed == 0 {
            return Self::qemu_default();
        }
        Self { tag_len: trimmed as u16, mount_tag: buf }
    }

    #[inline]
    pub const fn effective_len(&self) -> u8 {
        if self.tag_len as usize > VIRTIO_9P_MOUNT_TAG_BUF_BYTES {
            VIRTIO_9P_MOUNT_TAG_BUF_BYTES as u8
        } else {
            self.tag_len as u8
        }
    }

    #[inline]
    pub fn tag_slice(&self) -> &[u8] {
        &self.mount_tag[..self.effective_len() as usize]
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.tag_len.to_le_bytes());
        out[2..Self::SIZE].copy_from_slice(&self.mount_tag);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 2 {
            return None;
        }
        let raw_len = u16::from_le_bytes([raw[0], raw[1]]);
        if raw_len == 0 || raw_len == u16::MAX {
            return Some(Self::qemu_default());
        }
        let take = (raw_len as usize)
            .min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES)
            .min(raw.len().saturating_sub(2));
        if take == 0 {
            return Some(Self::qemu_default());
        }
        Some(Self::from_tag_bytes(&raw[2..2 + take]))
    }
}

/// `7`-byte `9P2000.L` PDU header (`[size: u32 LE, ptype: u8, tag: u16 LE]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct P9HeaderWire {
    pub size: u32,
    pub ptype: u8,
    pub tag: u16,
}

impl P9HeaderWire {
    pub const SIZE: usize = P9_HEADER_BYTES;

    #[inline]
    pub const fn new(size: u32, ptype: u8, tag: u16) -> Self {
        Self { size, ptype, tag }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.size.to_le_bytes());
        out[4] = self.ptype;
        out[5..7].copy_from_slice(&self.tag.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            size: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ptype: raw[4],
            tag: u16::from_le_bytes([raw[5], raw[6]]),
        })
    }
}

/// `13`-byte `9P2000.L` Server QID (`[qtype: u8, version: u32 LE, path: u64 LE]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct P9QidWire {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

impl P9QidWire {
    pub const SIZE: usize = 13;

    #[inline]
    pub const fn root_dir_default() -> Self {
        Self { qtype: P9_QTDIR, version: 0, path: P9_DEFAULT_ROOT_QID_PATH }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.qtype;
        out[1..5].copy_from_slice(&self.version.to_le_bytes());
        out[5..13].copy_from_slice(&self.path.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            qtype: raw[0],
            version: u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]),
            path: u64::from_le_bytes([
                raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12],
            ]),
        })
    }
}

/// `21`-byte `P9_TVERSION` (`100`) / `P9_RVERSION` (`101`) `"9P2000.L"` wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9VersionWire {
    pub ptype: u8,
    pub tag: u16,
    pub msize: u32,
    pub version: [u8; 8],
}

impl P9VersionWire {
    pub const SIZE: usize = P9_TVERSION_WIRE_BYTES;

    #[inline]
    pub const fn new_tversion(msize: u32) -> Self {
        Self { ptype: P9_TVERSION, tag: P9_NOTAG, msize, version: P9_VERSION_STR }
    }

    #[inline]
    pub const fn new_rversion(msize: u32) -> Self {
        Self { ptype: P9_RVERSION, tag: P9_NOTAG, msize, version: P9_VERSION_STR }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7].copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, self.ptype, self.tag).encode());
        out[7..11].copy_from_slice(&self.msize.to_le_bytes());
        out[11..13].copy_from_slice(&P9_VERSION_STR_LEN.to_le_bytes());
        out[13..21].copy_from_slice(&self.version);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if (hdr.size as usize) < 19 {
            return None;
        }
        let msize = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        let vlen = u16::from_le_bytes([raw[11], raw[12]]) as usize;
        if vlen != 8 || raw.len() < 13 + vlen {
            return None;
        }
        let mut version = [0u8; 8];
        version.copy_from_slice(&raw[13..21]);
        Some(Self { ptype: hdr.ptype, tag: hdr.tag, msize, version })
    }
}

/// `23`-byte `P9_TATTACH` (`104`, `fid`, `afid = P9_NOFID`, `uname = ""`, `aname = ""`, `n_uname = 0`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9TattachWire {
    pub tag: u16,
    pub fid: u32,
    pub afid: u32,
    pub n_uname: u32,
}

impl P9TattachWire {
    pub const SIZE: usize = P9_TATTACH_EMPTY_WIRE_BYTES;

    #[inline]
    pub const fn new_root(tag: u16, fid: u32) -> Self {
        Self { tag, fid, afid: P9_NOFID, n_uname: 0 }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7].copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, P9_TATTACH, self.tag).encode());
        out[7..11].copy_from_slice(&self.fid.to_le_bytes());
        out[11..15].copy_from_slice(&self.afid.to_le_bytes());
        out[15..17].copy_from_slice(&0u16.to_le_bytes());
        out[17..19].copy_from_slice(&0u16.to_le_bytes());
        out[19..23].copy_from_slice(&self.n_uname.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if hdr.ptype != P9_TATTACH || (hdr.size as usize) < Self::SIZE {
            return None;
        }
        let fid = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        let afid = u32::from_le_bytes([raw[11], raw[12], raw[13], raw[14]]);
        let ulen = u16::from_le_bytes([raw[15], raw[16]]) as usize;
        let alen = u16::from_le_bytes([raw[17], raw[18]]) as usize;
        let n_off = 19 + ulen + alen;
        if raw.len() < n_off + 4 {
            return None;
        }
        let n_uname = u32::from_le_bytes([raw[n_off], raw[n_off + 1], raw[n_off + 2], raw[n_off + 3]]);
        Some(Self { tag: hdr.tag, fid, afid, n_uname })
    }
}

/// `11`-byte `P9_TCLUNK` (`120`, `[size = 11, ptype = 120, tag, fid]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9TclunkWire {
    pub tag: u16,
    pub fid: u32,
}

impl P9TclunkWire {
    pub const SIZE: usize = P9_TCLUNK_WIRE_BYTES;

    #[inline]
    pub const fn new(tag: u16, fid: u32) -> Self {
        Self { tag, fid }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7].copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, P9_TCLUNK, self.tag).encode());
        out[7..11].copy_from_slice(&self.fid.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if hdr.ptype != P9_TCLUNK || (hdr.size as usize) < Self::SIZE {
            return None;
        }
        Some(Self {
            tag: hdr.tag,
            fid: u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]),
        })
    }
}

/// Normalizes `requested_msize` (`0` -> `8192`, `64..=1048576` -> wire `4096..=8192`).
#[inline]
pub const fn normalize_requested_msize(requested_msize: u32) -> Option<u32> {
    if requested_msize == 0 {
        return Some(P9_DEFAULT_MSIZE);
    }
    if requested_msize < P9_WIRE_MIN_MSIZE || requested_msize > P9_MAX_REQUESTED_MSIZE {
        return None;
    }
    let clamped = if requested_msize < P9_QEMU_MIN_MSIZE {
        P9_QEMU_MIN_MSIZE
    } else if requested_msize > P9_DEFAULT_MSIZE {
        P9_DEFAULT_MSIZE
    } else {
        requested_msize
    };
    Some(clamped)
}

/// Computes a deterministic non-zero FNV-1a-64 digest over `mount_tag`, `9P2000.L` replies, & cookie.
pub fn compute_p9_rpc_digest(mount_tag: &[u8], frames: &[&[u8]], probe_cookie: u64) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &b in mount_tag {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    for frame in frames {
        for &b in *frame {
            hash ^= b as u64;
            hash = hash.wrapping_mul(FNV1A64_PRIME);
        }
    }
    for b in probe_cookie.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    if hash == 0 { 1 } else { hash }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIO9PTransport`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub aer_cap_offset: u16,
    pub ats_cap_offset: u16,
    pub mount_tag_feature: bool,
    pub mount_tag: [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
    pub mount_tag_len: u8,
    pub negotiated_msize: u32,
    pub bar4_len_bytes: u64,
    pub iova_base: u64,
    pub completed_rpcs: u32,
    pub last_probe_op: u32,
    pub last_reply_ptype: u8,
    pub last_root_qid: P9QidWire,
    pub last_probe_digest: u64,
}

impl Default for Virtio9pTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl Virtio9pTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VIRTIO_9P_DOMAIN_ID,
            pci_bus: VIRTIO_9P_SECONDARY_BUS_DEFAULT,
            aer_cap_offset: VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT,
            ats_cap_offset: VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT,
            mount_tag_feature: false,
            mount_tag: [0u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
            mount_tag_len: 0,
            negotiated_msize: 0,
            bar4_len_bytes: 0,
            iova_base: VIRTIO_9P_DMA_IOVA_BASE,
            completed_rpcs: 0,
            last_probe_op: 0,
            last_reply_ptype: 0,
            last_root_qid: P9QidWire { qtype: 0, version: 0, path: 0 },
            last_probe_digest: 0,
        }
    }
}
