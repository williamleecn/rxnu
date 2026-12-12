//! Stage M84 (`v15.4.0`) — PCIe VirtIO 1.0/1.2 Modern Dynamic Memory Balloon Device
//! (`virtio-balloon-pci`, Spec 5.5, `1af4:1045` / `1af4:1002`) Register Offsets, Feature Bits,
//! Split Virtqueue Layout, 10-Byte `VirtioBalloonStat` & `BalloonPfnBatch` Wire Codecs,
//! and Lock-Free `SeqLock<VirtioBalloonTelemetry>` Snapshot.

use alloc::vec::Vec;

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_BALLOON_MODERN_DEV_ID: u16 = 0x1045;
pub const VIRTIO_BALLOON_TRANSITIONAL_DEV_ID: u16 = 0x1002;

/// Isolated Intel VT-d IOMMU domain & non-identity DMA IOVA aperture for `virtio-balloon-pci`.
pub const VIRTIO_BALLOON_VTD_DOMAIN_ID: u16 = 17;
pub const VIRTIO_BALLOON_IOVA_BASE: u64 = 0x0000_0000_3A00_0000;
pub const VIRTIO_BALLOON_PAGE_BYTES: usize = 4096;
pub const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;

/// VirtIO 1.0 device status register bits (`virtio_config.h`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.2 Sec 5.5.3 Memory Balloon device feature bits (bank 0 `0..31`).
pub const VIRTIO_BALLOON_F_MUST_TELL_HOST: u32 = 1 << 0;
pub const VIRTIO_BALLOON_F_STATS_VQ: u32 = 1 << 1;
pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u32 = 1 << 2;
pub const VIRTIO_BALLOON_F_FREE_PAGE_HINT: u32 = 1 << 3;

/// VirtIO 1.0 Transport feature bits (bank 1 `32..63`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO-PCI `virtio_pci_common_cfg` register offsets.
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;

/// VirtIO 1.2 Sec 5.5.4 `struct virtio_balloon_config` offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const CFG_NUM_PAGES_OFFSET: usize = 0;
pub const CFG_ACTUAL_OFFSET: usize = 4;
pub const CFG_BALLOON_MIN_BYTES: usize = 8;

/// VirtIO 1.2 Sec 5.5.2 Virtqueue indices (`inflateq`, `deflateq`, `statsq`).
pub const VQ_INFLATE: u16 = 0;
pub const VQ_DEFLATE: u16 = 1;
pub const VQ_STATS: u16 = 2;

/// Split Virtqueue ring capacity & 4-slot PFN/stats bounce-buffer layout inside 4 KiB VT-d DMA pages.
pub const BALLOON_QUEUE_SIZE: u16 = 8;
pub const BALLOON_PFN_BATCH_MAX: usize = 64;
pub const BALLOON_PFN_WIRE_BYTES: usize = 4;
pub const BALLOON_PFN_BATCH_WIRE_MAX: usize = BALLOON_PFN_BATCH_MAX * BALLOON_PFN_WIRE_BYTES;
pub const BALLOON_RING_SLOTS: usize = 4;
pub const BALLOON_SLOT_BYTES: usize = BALLOON_PFN_BATCH_WIRE_MAX;
pub const BALLOON_STATS_MAX_COUNT: usize = 8;
pub const BALLOON_POLL_SPINS: usize = 65_536;

/// Split Virtqueue intra-page offsets (`desc` @ `0x000`, `avail` @ `0x400`, `used` @ `0x800`).
pub const VRING_AVAIL_OFF: u64 = 0x400;
pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_OFF: u64 = 0x800;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;
pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_USED_ELEM_STRIDE: usize = 8;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

/// Non-identity VT-d Domain `17` IOVA page offsets relative to `VIRTIO_BALLOON_IOVA_BASE`.
pub const IOVA_OFF_INFLATE_RING: u64 = 0x0000;
pub const IOVA_OFF_INFLATE_BUF: u64 = 0x1000;
pub const IOVA_OFF_DEFLATE_RING: u64 = 0x2000;
pub const IOVA_OFF_DEFLATE_BUF: u64 = 0x3000;
pub const IOVA_OFF_STATS_RING: u64 = 0x4000;
pub const IOVA_OFF_STATS_BUF: u64 = 0x5000;

/// VirtIO 1.2 Sec 5.5.6.3 Memory Statistics tags (`VIRTIO_BALLOON_S_*` and shorthand `S_*` aliases).
pub const VIRTIO_BALLOON_S_SWAP_IN: u16 = 0;
pub const VIRTIO_BALLOON_S_SWAP_OUT: u16 = 1;
pub const VIRTIO_BALLOON_S_MAJFLT: u16 = 2;
pub const VIRTIO_BALLOON_S_MINFLT: u16 = 3;
pub const VIRTIO_BALLOON_S_MEMFREE: u16 = 4;
pub const VIRTIO_BALLOON_S_MEMTOT: u16 = 5;
pub const VIRTIO_BALLOON_S_AVAIL: u16 = 6;
pub const VIRTIO_BALLOON_S_CACHES: u16 = 7;

pub const S_SWAP_IN: u16 = VIRTIO_BALLOON_S_SWAP_IN;
pub const S_SWAP_OUT: u16 = VIRTIO_BALLOON_S_SWAP_OUT;
pub const S_MAJFLT: u16 = VIRTIO_BALLOON_S_MAJFLT;
pub const S_MINFLT: u16 = VIRTIO_BALLOON_S_MINFLT;
pub const S_MEMFREE: u16 = VIRTIO_BALLOON_S_MEMFREE;
pub const S_MEMTOT: u16 = VIRTIO_BALLOON_S_MEMTOT;
pub const S_AVAIL: u16 = VIRTIO_BALLOON_S_AVAIL;
pub const S_CACHES: u16 = VIRTIO_BALLOON_S_CACHES;

/// Exact 10-byte packed VirtIO 1.2 Sec 5.5.6.3 `struct virtio_balloon_stat` wire codec
/// (`tag: u16` LE at `[0..2]`, `val: u64` LE at `[2..10]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioBalloonStat {
    pub tag: u16,
    pub val: u64,
}

impl VirtioBalloonStat {
    pub const SIZE: usize = 10;

    #[inline]
    pub const fn new(tag: u16, val: u64) -> Self {
        Self { tag, val }
    }

    /// Encodes `self` into the exact 10-byte packed little-endian `virtio_balloon_stat` wire record.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.tag.to_le_bytes());
        out[2..10].copy_from_slice(&self.val.to_le_bytes());
        out
    }

    /// Decodes a 10-byte packed little-endian `virtio_balloon_stat` wire record from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            tag: u16::from_le_bytes([raw[0], raw[1]]),
            val: u64::from_le_bytes([
                raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
            ]),
        })
    }
}

/// Bounded 64-entry (`256`-byte) batch codec for `u32` 4 KiB guest PFNs (`pfn = (phys_addr >> 12) as u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalloonPfnBatch {
    pfns: [u32; BALLOON_PFN_BATCH_MAX],
    len: usize,
}

impl Default for BalloonPfnBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl BalloonPfnBatch {
    pub const MAX_PFNS: usize = BALLOON_PFN_BATCH_MAX;
    pub const MAX_WIRE_BYTES: usize = BALLOON_PFN_BATCH_WIRE_MAX;

    #[inline]
    pub const fn new() -> Self {
        Self {
            pfns: [0u32; BALLOON_PFN_BATCH_MAX],
            len: 0,
        }
    }

    /// Converts a 64-bit physical address to a VirtIO-Balloon 4 KiB PFN (`(phys_addr >> 12) as u32`).
    #[inline]
    pub const fn phys_to_pfn(phys_addr: u64) -> u32 {
        (phys_addr >> VIRTIO_BALLOON_PFN_SHIFT) as u32
    }

    /// Converts a VirtIO-Balloon 4 KiB `u32` PFN back to a 64-bit physical frame base address.
    #[inline]
    pub const fn pfn_to_phys(pfn: u32) -> u64 {
        (pfn as u64) << VIRTIO_BALLOON_PFN_SHIFT
    }

    /// Constructs a `BalloonPfnBatch` from `src` (`<= 64` PFNs).
    #[inline]
    pub fn from_pfns(src: &[u32]) -> Option<Self> {
        if src.len() > BALLOON_PFN_BATCH_MAX {
            return None;
        }
        let mut batch = Self::new();
        batch.pfns[..src.len()].copy_from_slice(src);
        batch.len = src.len();
        Some(batch)
    }

    /// Constructs a `BalloonPfnBatch` from physical frame addresses (`<= 64` frames).
    #[inline]
    pub fn from_phys_addrs(phys_addrs: &[u64]) -> Option<Self> {
        if phys_addrs.len() > BALLOON_PFN_BATCH_MAX {
            return None;
        }
        let mut batch = Self::new();
        for (i, &pa) in phys_addrs.iter().enumerate() {
            batch.pfns[i] = Self::phys_to_pfn(pa);
        }
        batch.len = phys_addrs.len();
        Some(batch)
    }

    /// Appends a single `u32` 4 KiB PFN if capacity remains (`< 64`).
    #[inline]
    pub fn push_pfn(&mut self, pfn: u32) -> bool {
        if self.len >= BALLOON_PFN_BATCH_MAX {
            return false;
        }
        self.pfns[self.len] = pfn;
        self.len += 1;
        true
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn wire_len(&self) -> usize {
        self.len * BALLOON_PFN_WIRE_BYTES
    }

    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        &self.pfns[..self.len]
    }

    /// Encodes active PFNs into `dst` as little-endian 4-byte wire elements, returning bytes written.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Option<usize> {
        let needed = self.wire_len();
        if dst.len() < needed {
            return None;
        }
        for (i, &pfn) in self.as_slice().iter().enumerate() {
            let off = i * BALLOON_PFN_WIRE_BYTES;
            dst[off..off + BALLOON_PFN_WIRE_BYTES].copy_from_slice(&pfn.to_le_bytes());
        }
        Some(needed)
    }

    /// Encodes active PFNs into a stack-resident `[u8; 256]` buffer alongside the valid byte length.
    #[inline]
    pub fn encode_fixed(&self) -> ([u8; BALLOON_PFN_BATCH_WIRE_MAX], usize) {
        let mut out = [0u8; BALLOON_PFN_BATCH_WIRE_MAX];
        let used = self.encode_into(&mut out).unwrap_or(0);
        (out, used)
    }

    /// Encodes active PFNs into an exact-length little-endian wire `Vec<u8>`.
    #[inline]
    pub fn encode(&self) -> Vec<u8> {
        Self::encode_pfns(self.as_slice())
    }

    /// Decodes a `BalloonPfnBatch` from little-endian 4-byte wire bytes (`raw.len() % 4 == 0`, `<= 256` bytes).
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() % BALLOON_PFN_WIRE_BYTES != 0 {
            return None;
        }
        let count = raw.len() / BALLOON_PFN_WIRE_BYTES;
        if count > BALLOON_PFN_BATCH_MAX {
            return None;
        }
        let mut batch = Self::new();
        for i in 0..count {
            let off = i * BALLOON_PFN_WIRE_BYTES;
            batch.pfns[i] = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }
        batch.len = count;
        Some(batch)
    }

    /// Encodes an arbitrary `u32` PFN slice into little-endian 4-byte wire format.
    #[inline]
    pub fn encode_pfns(pfns: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pfns.len() * BALLOON_PFN_WIRE_BYTES);
        for &pfn in pfns {
            out.extend_from_slice(&pfn.to_le_bytes());
        }
        out
    }

    /// Decodes an arbitrary little-endian 4-byte PFN wire buffer (`raw.len() % 4 == 0`) into a `Vec<u32>`.
    #[inline]
    pub fn decode_pfns(raw: &[u8]) -> Option<Vec<u32>> {
        if raw.len() % BALLOON_PFN_WIRE_BYTES != 0 {
            return None;
        }
        let count = raw.len() / BALLOON_PFN_WIRE_BYTES;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * BALLOON_PFN_WIRE_BYTES;
            out.push(u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]));
        }
        Some(out)
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOBalloon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBalloonTelemetry {
    pub vtd_domain_id: u16,
    pub deflate_on_oom: bool,
    pub target_pages: u32,
    pub actual_pages: u32,
    pub inflate_batches: u64,
    pub deflate_batches: u64,
    pub inflated_pages_total: u64,
    pub deflated_pages_total: u64,
    pub stats_pushes: u64,
}

impl Default for VirtioBalloonTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioBalloonTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_BALLOON_VTD_DOMAIN_ID,
            deflate_on_oom: false,
            target_pages: 0,
            actual_pages: 0,
            inflate_batches: 0,
            deflate_batches: 0,
            inflated_pages_total: 0,
            deflated_pages_total: 0,
            stats_pushes: 0,
        }
    }
}
