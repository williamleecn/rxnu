#![forbid(unsafe_code)]

//! Apple APFS Space Manager wire structures & chunk allocation bitmap scanner
//! matching the Apple File System Reference (`spaceman_phys_t`, `cib_phys_t`,
//! `cia_phys_t`, Free-Queue B-Tree key, and little-endian chunk bitmaps).

/// Raw APFS object type for Space Manager (`OBJECT_TYPE_SPACEMAN`).
pub const OBJECT_TYPE_SPACEMAN: u32 = 0x05;

/// Raw APFS object type for Chunk Info Address Block (`OBJECT_TYPE_SPACEMAN_CAB`).
pub const OBJECT_TYPE_SPACEMAN_CAB: u32 = 0x06;

/// Raw APFS object type for Chunk Info Block (`OBJECT_TYPE_SPACEMAN_CIB`).
pub const OBJECT_TYPE_SPACEMAN_CIB: u32 = 0x07;

/// Raw APFS object type for Space Manager Allocation Bitmap (`OBJECT_TYPE_SPACEMAN_BITMAP`).
pub const OBJECT_TYPE_SPACEMAN_BITMAP: u32 = 0x08;

/// Raw APFS object type for Space Manager Free Queue (`OBJECT_TYPE_SPACEMAN_FREE_QUEUE`).
pub const OBJECT_TYPE_SPACEMAN_FREE_QUEUE: u32 = 0x09;

/// Space Manager flag indicating versioned allocation metadata (`SM_FLAG_VERSIONED`).
pub const SM_FLAG_VERSIONED: u32 = 0x0000_0001;

/// Space Manager main data zone index (`SM_DATAZONE_MAIN`).
pub const SM_DATAZONE_MAIN: usize = 0;

/// Space Manager tier-2 data zone index (`SM_DATAZONE_TIER2`).
pub const SM_DATAZONE_TIER2: usize = 1;

/// Internal-pool free queue index (`SFQ_IP`).
pub const SFQ_IP: usize = 0;

/// Main device free queue index (`SFQ_MAIN`).
pub const SFQ_MAIN: usize = 1;

/// Tier-2 device free queue index (`SFQ_TIER2`).
pub const SFQ_TIER2: usize = 2;

/// Total number of Space Manager free queues (`SFQ_COUNT`).
pub const SFQ_COUNT: usize = 3;

/// Size of `obj_phys_t` header in bytes.
pub const OBJ_PHYS_HEADER_SIZE: usize = 32;

/// Wire size of `ChunkInfoWire` (`chunk_info_t`, 32 bytes LE).
pub const CHUNK_INFO_WIRE_SIZE: usize = 32;

/// Wire size of `ChunkInfoBlockHdrWire` (`chunk_info_block_t` header, 40 bytes LE).
pub const CHUNK_INFO_BLOCK_HDR_WIRE_SIZE: usize = 40;

/// Wire size of `SpacemanFreeQueueKeyWire` (`spaceman_free_queue_key_t`, 16 bytes LE).
pub const SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE: usize = 16;

/// Errors returned by APFS Space Manager wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpacemanSpecError {
    /// Input buffer is shorter than the required wire structure size.
    Truncated,
}

/// On-disk `chunk_info_t` entry describing one allocation chunk (32 bytes LE).
///
/// Layout:
/// - `+0x00`: `ci_xid: u64`
/// - `+0x08`: `ci_addr: u64`
/// - `+0x10`: `ci_block_count: u32`
/// - `+0x14`: `ci_free_count: u32`
/// - `+0x18`: `ci_bitmap_addr: u64`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfoWire {
    pub ci_xid: u64,
    pub ci_addr: u64,
    pub ci_block_count: u32,
    pub ci_free_count: u32,
    pub ci_bitmap_addr: u64,
}

impl ChunkInfoWire {
    /// Encodes this `chunk_info_t` into a 32-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; CHUNK_INFO_WIRE_SIZE] {
        let mut out = [0u8; CHUNK_INFO_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.ci_xid.to_le_bytes());
        out[8..16].copy_from_slice(&self.ci_addr.to_le_bytes());
        out[16..20].copy_from_slice(&self.ci_block_count.to_le_bytes());
        out[20..24].copy_from_slice(&self.ci_free_count.to_le_bytes());
        out[24..32].copy_from_slice(&self.ci_bitmap_addr.to_le_bytes());
        out
    }

    /// Decodes a `chunk_info_t` from the start of a little-endian buffer.
    pub fn decode_le(buf: &[u8]) -> Result<Self, SpacemanSpecError> {
        if buf.len() < CHUNK_INFO_WIRE_SIZE {
            return Err(SpacemanSpecError::Truncated);
        }
        Ok(Self {
            ci_xid: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            ci_addr: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            ci_block_count: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            ci_free_count: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            ci_bitmap_addr: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
        })
    }
}

/// On-disk header of `chunk_info_block_t` (`cib_phys_t`, 40 bytes LE).
///
/// Layout:
/// - `+0x00`: `cib_o: [u8; 32]` (`obj_phys_t` header)
/// - `+0x20`: `cib_index: u32`
/// - `+0x24`: `cib_chunk_info_count: u32`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfoBlockHdrWire {
    pub cib_o: [u8; OBJ_PHYS_HEADER_SIZE],
    pub cib_index: u32,
    pub cib_chunk_info_count: u32,
}

impl ChunkInfoBlockHdrWire {
    /// Encodes this `chunk_info_block_t` header into a 40-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; CHUNK_INFO_BLOCK_HDR_WIRE_SIZE] {
        let mut out = [0u8; CHUNK_INFO_BLOCK_HDR_WIRE_SIZE];
        out[0..OBJ_PHYS_HEADER_SIZE].copy_from_slice(&self.cib_o);
        out[32..36].copy_from_slice(&self.cib_index.to_le_bytes());
        out[36..40].copy_from_slice(&self.cib_chunk_info_count.to_le_bytes());
        out
    }

    /// Decodes a `chunk_info_block_t` header from the start of a little-endian buffer.
    pub fn decode_le(buf: &[u8]) -> Result<Self, SpacemanSpecError> {
        if buf.len() < CHUNK_INFO_BLOCK_HDR_WIRE_SIZE {
            return Err(SpacemanSpecError::Truncated);
        }
        let mut cib_o = [0u8; OBJ_PHYS_HEADER_SIZE];
        cib_o.copy_from_slice(&buf[0..OBJ_PHYS_HEADER_SIZE]);
        Ok(Self {
            cib_o,
            cib_index: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
            cib_chunk_info_count: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
        })
    }
}

/// On-disk `spaceman_free_queue_key_t` B-Tree key (16 bytes LE).
///
/// Layout:
/// - `+0x00`: `sfqk_xid: u64`
/// - `+0x08`: `sfqk_paddr: u64`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacemanFreeQueueKeyWire {
    pub sfqk_xid: u64,
    pub sfqk_paddr: u64,
}

impl SpacemanFreeQueueKeyWire {
    /// Encodes this free-queue key into a 16-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE] {
        let mut out = [0u8; SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.sfqk_xid.to_le_bytes());
        out[8..16].copy_from_slice(&self.sfqk_paddr.to_le_bytes());
        out
    }

    /// Decodes a free-queue key from the start of a little-endian buffer.
    pub fn decode_le(buf: &[u8]) -> Result<Self, SpacemanSpecError> {
        if buf.len() < SPACEMAN_FREE_QUEUE_KEY_WIRE_SIZE {
            return Err(SpacemanSpecError::Truncated);
        }
        Ok(Self {
            sfqk_xid: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            sfqk_paddr: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }
}

/// Checks whether block `bit_idx` is marked allocated (`1`) in a little-endian APFS chunk bitmap.
///
/// Returns `None` if `bit_idx` falls outside `bmap`.
#[inline]
pub fn apfs_bitmap_is_allocated(bmap: &[u8], bit_idx: usize) -> Option<bool> {
    let byte = *bmap.get(bit_idx / 8)?;
    let mask = 1u8 << (bit_idx & 7);
    Some((byte & mask) != 0)
}

/// Counts free (`0`) blocks across `0..total_blocks` in a little-endian APFS chunk bitmap.
///
/// Returns `None` if `bmap` does not contain enough bytes for `total_blocks`.
pub fn apfs_bitmap_count_free(bmap: &[u8], total_blocks: usize) -> Option<u32> {
    let needed_bytes = total_blocks.div_ceil(8);
    if bmap.len() < needed_bytes {
        return None;
    }
    let full_bytes = total_blocks / 8;
    let rem_bits = total_blocks & 7;
    let mut free: u32 = 0;
    for &b in &bmap[..full_bytes] {
        free = free.checked_add(b.count_zeros())?;
    }
    if rem_bits > 0 {
        let last = bmap[full_bytes];
        for bit in 0..rem_bits {
            if (last & (1u8 << bit)) == 0 {
                free = free.checked_add(1)?;
            }
        }
    }
    Some(free)
}

/// Finds the first contiguous run of `needed` free (`0`) blocks in `0..total_blocks`.
///
/// Returns `None` if `needed == 0`, `needed > total_blocks`, `bmap` is too short,
/// or no contiguous run of length `needed` exists.
pub fn apfs_bitmap_find_contiguous_free(
    bmap: &[u8],
    total_blocks: usize,
    needed: usize,
) -> Option<usize> {
    if needed == 0 || needed > total_blocks || bmap.len() < total_blocks.div_ceil(8) {
        return None;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for idx in 0..total_blocks {
        let byte = bmap[idx / 8];
        let is_used = (byte & (1u8 << (idx & 7))) != 0;
        if is_used {
            run_len = 0;
        } else {
            if run_len == 0 {
                run_start = idx;
            }
            run_len += 1;
            if run_len == needed {
                return Some(run_start);
            }
        }
    }
    None
}

/// Sets or clears bits `start..start+count` in a little-endian APFS chunk bitmap.
///
/// Returns `false` (without mutating `bmap`) if the range overflows or exceeds `bmap.len() * 8`.
pub fn apfs_bitmap_set_range(
    bmap: &mut [u8],
    start: usize,
    count: usize,
    allocated: bool,
) -> bool {
    if count == 0 {
        return true;
    }
    let Some(end) = start.checked_add(count) else {
        return false;
    };
    if end.div_ceil(8) > bmap.len() {
        return false;
    }
    for idx in start..end {
        let mask = 1u8 << (idx & 7);
        if allocated {
            bmap[idx / 8] |= mask;
        } else {
            bmap[idx / 8] &= !mask;
        }
    }
    true
}
