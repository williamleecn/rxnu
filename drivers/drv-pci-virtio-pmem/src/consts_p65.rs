#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `consts.rs`.

use super::*;

/// `16`-byte OASIS VirtIO 1.2 §5.13.4 `struct virtio_pmem_config` wire codec (`BAR4 + 0x2000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtioPmemConfigWire {
    pub start: u64,
    pub size: u64,
}

impl Default for VirtioPmemConfigWire {
    fn default() -> Self {
        Self::qemu_default()
    }
}

impl VirtioPmemConfigWire {
    pub const SIZE: usize = VIRTIO_PMEM_CONFIG_BYTES;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self {
            start: VIRTIO_PMEM_DEFAULT_START_PA,
            size: VIRTIO_PMEM_DEFAULT_SIZE_BYTES,
        }
    }

    #[inline]
    pub const fn with_geometry(start: u64, size: u64) -> Self {
        Self { start, size }
    }

    #[inline]
    pub const fn is_valid_geometry(&self) -> bool {
        let page = VIRTIO_PMEM_WINDOW_PAGE_BYTES as u64;
        self.start >= page
            && (self.start % page) == 0
            && self.size >= page
            && (self.size % page) == 0
            && self.start.checked_add(self.size).is_some()
    }

    #[inline]
    pub const fn region_mb(&self) -> u32 {
        let mb = self.size / VIRTIO_PMEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) {
            u32::MAX
        } else {
            mb as u32
        }
    }

    #[inline]
    pub const fn window_pages_4k(&self) -> u32 {
        let pages = self.size / (VIRTIO_PMEM_WINDOW_PAGE_BYTES as u64);
        if pages > (u32::MAX as u64) {
            u32::MAX
        } else {
            pages as u32
        }
    }

    /// Resolves the physical base address of a `4096`-byte window inside `[start .. start + size)`.
    #[inline]
    pub fn window_page_pa(&self, window_offset_4k: u32) -> Option<u64> {
        if !self.is_valid_geometry() {
            return None;
        }
        let page = VIRTIO_PMEM_WINDOW_PAGE_BYTES as u64;
        let byte_off = (window_offset_4k as u64).checked_mul(page)?;
        let end_off = byte_off.checked_add(page)?;
        if end_off > self.size {
            return None;
        }
        self.start.checked_add(byte_off)
    }

    pub fn encode(&self) -> [u8; VIRTIO_PMEM_CONFIG_BYTES] {
        let mut out = [0u8; VIRTIO_PMEM_CONFIG_BYTES];
        out[0x00..0x08].copy_from_slice(&self.start.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let r64 = |s: &[u8]| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        Some(Self {
            start: r64(&raw[0x00..0x08]),
            size: r64(&raw[0x08..0x10]),
        })
    }
}

/// `4`-byte OASIS VirtIO 1.2 §5.13.6 `struct virtio_pmem_req` wire codec (`req_vq` device-readable).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioPmemReqWire {
    pub req_type: u32,
}

impl VirtioPmemReqWire {
    pub const SIZE: usize = VIRTIO_PMEM_REQ_BYTES;

    #[inline]
    pub const fn new(req_type: u32) -> Self {
        Self { req_type }
    }

    #[inline]
    pub const fn flush() -> Self {
        Self {
            req_type: VIRTIO_PMEM_REQ_TYPE_FLUSH,
        }
    }

    /// Validates that `req_type == VIRTIO_PMEM_REQ_TYPE_FLUSH (0)`.
    #[inline]
    pub const fn from_checked_type(req_type: u32) -> Option<Self> {
        if req_type == VIRTIO_PMEM_REQ_TYPE_FLUSH {
            Some(Self { req_type })
        } else {
            None
        }
    }

    pub fn encode(&self) -> [u8; VIRTIO_PMEM_REQ_BYTES] {
        self.req_type.to_le_bytes()
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            req_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        })
    }
}

/// `4`-byte OASIS VirtIO 1.2 §5.13.6 `struct virtio_pmem_resp` wire codec (`req_vq` device-writable).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioPmemRespWire {
    pub ret: u32,
}

impl VirtioPmemRespWire {
    pub const SIZE: usize = VIRTIO_PMEM_RESP_BYTES;

    #[inline]
    pub const fn new(ret: u32) -> Self {
        Self { ret }
    }

    #[inline]
    pub const fn ok() -> Self {
        Self {
            ret: VIRTIO_PMEM_RESP_RET_OK,
        }
    }

    #[inline]
    pub const fn err_io() -> Self {
        Self {
            ret: VIRTIO_PMEM_RESP_RET_EIO,
        }
    }

    pub fn encode(&self) -> [u8; VIRTIO_PMEM_RESP_BYTES] {
        self.ret.to_le_bytes()
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            ret: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        })
    }
}

/// Evaluates an authentic QEMU 7.2.22 `hw/virtio/virtio-pmem.c` `req_vq` command.
#[inline]
pub const fn eval_qemu_virtio_pmem_req(req: &VirtioPmemReqWire) -> VirtioPmemRespWire {
    if req.req_type == VIRTIO_PMEM_REQ_TYPE_FLUSH {
        VirtioPmemRespWire::ok()
    } else {
        VirtioPmemRespWire::err_io()
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOPmemController`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioPmemTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub aer_cap_offset: u16,
    pub ats_cap_offset: u16,
    pub shmem_region_feature: bool,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub region_mb: u32,
    pub window_pages_4k: u32,
    pub iova_base: u64,
    pub flushes_completed: u32,
    pub flush_requests_total: u64,
    pub last_req_type: u32,
    pub last_flush_ret: u32,
    pub last_window_offset_4k: u32,
    pub last_write_pattern: u64,
    pub last_readback_pattern: u64,
}

impl VirtioPmemTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VIRTIO_PMEM_DOMAIN_ID,
            pci_bus: VIRTIO_PMEM_SECONDARY_BUS_DEFAULT,
            aer_cap_offset: VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT,
            ats_cap_offset: VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT,
            shmem_region_feature: false,
            region_base_pa: VIRTIO_PMEM_DEFAULT_START_PA,
            region_size_bytes: 0,
            region_mb: 0,
            window_pages_4k: 0,
            iova_base: VIRTIO_PMEM_DMA_IOVA_BASE,
            flushes_completed: 0,
            flush_requests_total: 0,
            last_req_type: 0,
            last_flush_ret: 0,
            last_window_offset_4k: 0,
            last_write_pattern: 0,
            last_readback_pattern: 0,
        }
    }
}
