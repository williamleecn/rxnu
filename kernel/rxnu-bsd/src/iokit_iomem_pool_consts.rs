#![forbid(unsafe_code)]

//! Stage M188 (`v36.3.0`) of Phase XXXVIII — Darwin 24.2 IOKit `IOBufferMemoryDescriptor` /
//! `IOSubMemoryDescriptor` Zero-Copy Shared DMA Pool, Read-Only Sub-Slice Guard &
//! `IODMACommand` 64-Bit Segment Auditor (`/dev/iomempool`), `sysctl kern.iokit_iomem_pool_summary`
//! (`[1, 269]`), and Fixed-Size Little-Endian `ioctl` Wire Codecs (`IoBufferPoolAllocSliceWire`
//! `48B`, `IoDmaCommandSegmentWire` `40B`).

/// VFS character device path for the Darwin 24.2 IOKit Zero-Copy Shared DMA Pool (`/dev/iomempool`).
pub const DEV_IOMEMPOOL_PATH: &str = "/dev/iomempool";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_iomem_pool_summary` (`[1, 269]`).
pub const KERN_IOKIT_IOMEM_POOL_SUMMARY_OID: i32 = 269;

/// Alias for `KERN_IOKIT_IOMEM_POOL_SUMMARY_OID` (`269`).
pub const CTL_KERN_IOKIT_IOMEM_POOL_SUMMARY: i32 = KERN_IOKIT_IOMEM_POOL_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitIoMemPoolSubsystem` (`kern.iokit_iomem_pool_summary`).
pub const SYSCTL_IOKIT_IOMEM_POOL_SUMMARY_NAME: &str = "kern.iokit_iomem_pool_summary";

/// Alias for `SYSCTL_IOKIT_IOMEM_POOL_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_IOMEM_POOL_SUMMARY_NAME: &str = SYSCTL_IOKIT_IOMEM_POOL_SUMMARY_NAME;

/// `IOMemoryDescriptor` DMA direction `1`: device-to-host / read-only (`kIODirectionIn`).
pub const IOMEM_DIR_IN_RO: u32 = 1;

/// `IOMemoryDescriptor` DMA direction `2`: host-to-device / write-only (`kIODirectionOut`).
pub const IOMEM_DIR_OUT_WO: u32 = 2;

/// `IOMemoryDescriptor` DMA direction `3`: bidirectional read-write (`kIODirectionInOut`).
pub const IOMEM_DIR_INOUT_RW: u32 = 3;

/// Low 2-bit direction mask on `dir_flags` (`0x03`).
pub const IOMEM_DIR_MASK: u32 = 0x03;

/// `IOBufferMemoryDescriptor` option flag requesting physically contiguous wired pages (`1 << 8`).
/// Allocations `> 1 MiB` (`1_048_576` bytes) with this flag require `caller_euid == 0`.
pub const IOMEM_OPT_CONTIGUOUS_WIRED: u32 = 1 << 8;

/// Maximum number of concurrently active root + sub-slice `IOMemoryDescriptor` entries (`64`).
pub const IOMPOOL_MAX_DESCS: usize = 64;

/// Deterministic page-aligned synthetic VT-d / DART IOVA base for root descriptors (`0x5800_0000`).
pub const IOMPOOL_SYNTH_IOVA_BASE: u64 = 0x5800_0000;

/// Per-allocation `16 MiB` synthetic IOVA stride (`0x0100_0000`) preventing root buffer overlap.
pub const IOMPOOL_SYNTH_IOVA_STRIDE: u64 = 0x0100_0000;

/// Hardware 4 KiB DMA page size in bytes (`4096`).
pub const IOMEM_PAGE_SIZE: u64 = 4096;

/// Low 12-bit 4 KiB page offset mask (`0xFFF`).
pub const IOMEM_PAGE_MASK: u64 = 0x0FFF;

/// Minimum root `IOBufferMemoryDescriptor` allocation length (`4096` bytes / 1 page).
pub const IOMEM_MIN_BUFFER_LEN: u64 = 4096;

/// Maximum root `IOBufferMemoryDescriptor` allocation length (`16 MiB` / `16_777_216` bytes).
pub const IOMEM_MAX_BUFFER_LEN: u64 = 16 * 1024 * 1024;

/// Maximum unprivileged (`caller_euid != 0`) `IOMEM_OPT_CONTIGUOUS_WIRED` buffer size (`1 MiB`).
pub const IOMEM_UNPRIV_CONTIGUOUS_MAX_LEN: u64 = 1024 * 1024;

/// Minimum `IODMACommand` maximum segment length (`4096` bytes).
pub const IOMPOOL_MIN_DMA_SEG_LEN: u32 = 4096;

/// Fixed byte length for `IoBufferPoolAllocSliceWire` (`48` bytes).
pub const IOBUFFER_ALLOC_SLICE_WIRE_LEN: usize = 48;

/// Fixed byte length for `IoDmaCommandSegmentWire` (`40` bytes).
pub const IODMA_COMMAND_SEG_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('I', 1, IoBufferPoolAllocSliceWire)` (`48` bytes): allocate root buffer,
/// create zero-copy `IOSubMemoryDescriptor` sub-slice, or release descriptor.
pub const IOMPOOL_IOC_ALLOC_SLICE: u64 = 0xC030_4901;

/// Darwin `ioctl` `_IOWR('I', 2, IoDmaCommandSegmentWire)` (`40` bytes): `IODMACommand` 64-bit
/// segment alignment auditor, prepare/pin, and complete/unpin.
pub const IOMPOOL_IOC_DMA_PREPARE: u64 = 0xC028_4902;

/// `IoBufferPoolAllocSliceWire::op` (`1`): allocate root `IOBufferMemoryDescriptor`.
pub const IOMPOOL_OP_ALLOC_BUFFER: u32 = 1;

/// `IoBufferPoolAllocSliceWire::op` (`2`): create zero-copy `IOSubMemoryDescriptor` sub-slice.
pub const IOMPOOL_OP_CREATE_SUBSLICE: u32 = 2;

/// `IoBufferPoolAllocSliceWire::op` (`3`): release an unpinned leaf descriptor.
pub const IOMPOOL_OP_RELEASE_DESC: u32 = 3;

/// `IoDmaCommandSegmentWire::op` (`1`): audit alignment, compute 64-bit DMA segments, and pin.
pub const IOMPOOL_DMA_OP_PREPARE_PIN: u32 = 1;

/// `IoDmaCommandSegmentWire::op` (`2`): complete DMA transfer and unpin descriptor.
pub const IOMPOOL_DMA_OP_COMPLETE_UNPIN: u32 = 2;

/// Extracts the 2-bit DMA direction (`dir_flags & IOMEM_DIR_MASK`).
#[inline]
pub const fn iomem_dir(dir_flags: u32) -> u32 {
    dir_flags & IOMEM_DIR_MASK
}

/// Returns `true` iff `(dir_flags & IOMEM_DIR_MASK)` is in `IOMEM_DIR_IN_RO..=IOMEM_DIR_INOUT_RW` (`1..=3`).
#[inline]
pub const fn is_valid_iomem_dir(dir_flags: u32) -> bool {
    let dir = iomem_dir(dir_flags);
    dir >= IOMEM_DIR_IN_RO && dir <= IOMEM_DIR_INOUT_RW
}

/// Returns `true` iff `dir_flags` requests physically contiguous wired memory (`1 << 8`).
#[inline]
pub const fn is_contiguous_wired(dir_flags: u32) -> bool {
    (dir_flags & IOMEM_OPT_CONTIGUOUS_WIRED) != 0
}

/// Returns `true` iff `length_bytes` is in `4096..=16_777_216` and 4 KiB page-aligned.
#[inline]
pub const fn is_valid_root_buffer_len(length_bytes: u64) -> bool {
    length_bytes >= IOMEM_MIN_BUFFER_LEN
        && length_bytes <= IOMEM_MAX_BUFFER_LEN
        && (length_bytes & IOMEM_PAGE_MASK) == 0
}

/// Returns `true` iff `ALLOC_BUFFER` requires `caller_euid == 0` (`CONTIGUOUS_WIRED` and `> 1 MiB`).
#[inline]
pub const fn requires_root_for_contiguous(dir_flags: u32, length_bytes: u64) -> bool {
    is_contiguous_wired(dir_flags) && length_bytes > IOMEM_UNPRIV_CONTIGUOUS_MAX_LEN
}

/// Returns `true` iff a sub-slice `child_dir_flags` attempts a writable DMA direction (`OUT_WO` or
/// `INOUT_RW`) against a read-only (`IOMEM_DIR_IN_RO`) parent descriptor.
#[inline]
pub const fn violates_ro_subslice_guard(parent_dir_flags: u32, child_dir_flags: u32) -> bool {
    iomem_dir(parent_dir_flags) == IOMEM_DIR_IN_RO && iomem_dir(child_dir_flags) != IOMEM_DIR_IN_RO
}

/// Computes the deterministic page-aligned synthetic IOVA base for root allocation sequence `seq`:
/// `IOMPOOL_SYNTH_IOVA_BASE + (seq * 0x0100_0000)`.
#[inline]
pub const fn synthesize_root_iova_base(seq: u64) -> u64 {
    IOMPOOL_SYNTH_IOVA_BASE.wrapping_add(seq.wrapping_mul(IOMPOOL_SYNTH_IOVA_STRIDE))
}

/// Returns `true` iff `(align_mask + 1)` is a power of two (evaluated in `u64` so `u32::MAX` never overflows).
#[inline]
pub const fn is_valid_dma_align_mask(align_mask: u32) -> bool {
    ((align_mask as u64) + 1).is_power_of_two()
}

/// Returns `true` iff `iova_base` satisfies `(iova_base & (align_mask as u64)) == 0`.
#[inline]
pub const fn is_iova_aligned(iova_base: u64, align_mask: u32) -> bool {
    (iova_base & (align_mask as u64)) == 0
}

/// Computes `(seg0_len, segment_count)` for `length_bytes` segmented by `max_seg_len` (`>= 4096`).
#[inline]
pub const fn compute_dma_segments(length_bytes: u64, max_seg_len: u32) -> (u64, u32) {
    if max_seg_len == 0 {
        return (0, 0);
    }
    let max_u64 = max_seg_len as u64;
    let seg0_len = if length_bytes < max_u64 {
        length_bytes
    } else {
        max_u64
    };
    let seg_count = length_bytes.div_ceil(max_u64) as u32;
    (seg0_len, seg_count)
}

/// Symbolic human-readable name for a 2-bit `IOMemoryDescriptor` DMA direction.
#[inline]
pub const fn iomem_dir_name(dir_flags: u32) -> &'static str {
    match iomem_dir(dir_flags) {
        IOMEM_DIR_IN_RO => "InRO",
        IOMEM_DIR_OUT_WO => "OutWO",
        IOMEM_DIR_INOUT_RW => "InOutRW",
        _ => "InvalidDir",
    }
}

/// 48-byte wire payload for `IOMPOOL_IOC_ALLOC_SLICE` (`0xC030_4901`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`ALLOC_BUFFER = 1`, `CREATE_SUBSLICE = 2`, `RELEASE_DESC = 3`)
/// - `[4..8]`   `dir_flags: u32`
/// - `[8..12]`  `parent_desc_id: u32`
/// - `[12..16]` `desc_id_in: u32`
/// - `[16..24]` `offset_bytes: u64`
/// - `[24..32]` `length_bytes: u64`
/// - `[32..36]` `out_desc_id: u32`
/// - `[36..40]` `out_active_descs: u32`
/// - `[40..48]` `out_iova_base: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoBufferPoolAllocSliceWire {
    pub op: u32,
    pub dir_flags: u32,
    pub parent_desc_id: u32,
    pub desc_id_in: u32,
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub out_desc_id: u32,
    pub out_active_descs: u32,
    pub out_iova_base: u64,
}

impl IoBufferPoolAllocSliceWire {
    pub const SIZE: usize = IOBUFFER_ALLOC_SLICE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            dir_flags: 0,
            parent_desc_id: 0,
            desc_id_in: 0,
            offset_bytes: 0,
            length_bytes: 0,
            out_desc_id: 0,
            out_active_descs: 0,
            out_iova_base: 0,
        }
    }

    #[inline]
    pub const fn new_alloc_buffer(dir_flags: u32, length_bytes: u64) -> Self {
        Self {
            op: IOMPOOL_OP_ALLOC_BUFFER,
            dir_flags,
            length_bytes,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_create_subslice(
        parent_desc_id: u32,
        dir_flags: u32,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> Self {
        Self {
            op: IOMPOOL_OP_CREATE_SUBSLICE,
            dir_flags,
            parent_desc_id,
            offset_bytes,
            length_bytes,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_release_desc(desc_id_in: u32) -> Self {
        Self {
            op: IOMPOOL_OP_RELEASE_DESC,
            desc_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOBUFFER_ALLOC_SLICE_WIRE_LEN] {
        let mut out = [0u8; IOBUFFER_ALLOC_SLICE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.dir_flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.parent_desc_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.desc_id_in.to_le_bytes());
        out[16..24].copy_from_slice(&self.offset_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.length_bytes.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_desc_id.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_active_descs.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_iova_base.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOBUFFER_ALLOC_SLICE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            dir_flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            parent_desc_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            desc_id_in: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            offset_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            length_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_desc_id: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_active_descs: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_iova_base: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `IOMPOOL_IOC_DMA_PREPARE` (`0xC028_4902`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`PREPARE_PIN = 1`, `COMPLETE_UNPIN = 2`)
/// - `[4..8]`   `desc_id: u32`
/// - `[8..12]`  `align_mask: u32`
/// - `[12..16]` `max_seg_len: u32`
/// - `[16..24]` `out_seg0_iova: u64`
/// - `[24..32]` `out_seg0_len: u64`
/// - `[32..36]` `out_segment_count: u32`
/// - `[36..40]` `out_pinned_descs: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDmaCommandSegmentWire {
    pub op: u32,
    pub desc_id: u32,
    pub align_mask: u32,
    pub max_seg_len: u32,
    pub out_seg0_iova: u64,
    pub out_seg0_len: u64,
    pub out_segment_count: u32,
    pub out_pinned_descs: u32,
}

impl IoDmaCommandSegmentWire {
    pub const SIZE: usize = IODMA_COMMAND_SEG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            desc_id: 0,
            align_mask: 0,
            max_seg_len: 0,
            out_seg0_iova: 0,
            out_seg0_len: 0,
            out_segment_count: 0,
            out_pinned_descs: 0,
        }
    }

    #[inline]
    pub const fn new_prepare_pin(desc_id: u32, align_mask: u32, max_seg_len: u32) -> Self {
        Self {
            op: IOMPOOL_DMA_OP_PREPARE_PIN,
            desc_id,
            align_mask,
            max_seg_len,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_complete_unpin(desc_id: u32) -> Self {
        Self {
            op: IOMPOOL_DMA_OP_COMPLETE_UNPIN,
            desc_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IODMA_COMMAND_SEG_WIRE_LEN] {
        let mut out = [0u8; IODMA_COMMAND_SEG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.desc_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.align_mask.to_le_bytes());
        out[12..16].copy_from_slice(&self.max_seg_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_seg0_iova.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_seg0_len.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_segment_count.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_pinned_descs.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IODMA_COMMAND_SEG_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            desc_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            align_mask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            max_seg_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_seg0_iova: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_seg0_len: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_segment_count: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_pinned_descs: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
