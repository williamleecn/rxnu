#![forbid(unsafe_code)]

//! Apple TN1150 HFS+ `AllocationFile` (`kHFSAllocationFileID = 6`)
//! MSB-first (`0x80 >> (block & 7)`) big-endian block bitmap scanner and allocator codec.

/// Reserved Catalog Node ID for the HFS+ `AllocationFile` (`kHFSAllocationFileID`).
pub const K_HFS_ALLOCATION_FILE_ID: u32 = 6;

/// Returns whether allocation block `alloc_block` is marked used (`1`) in an HFS+ MSB-first bitmap.
///
/// Per Apple TN1150, within each byte bit `7` (mask `0x80`) represents the lowest allocation
/// block index (`block & 7 == 0`) and bit `0` (mask `0x01`) represents `block & 7 == 7`.
/// Returns `None` if `alloc_block` falls outside `bmap`.
#[inline]
pub fn hfsplus_bitmap_is_block_used(bmap: &[u8], alloc_block: u32) -> Option<bool> {
    let idx = alloc_block as usize;
    let byte = *bmap.get(idx / 8)?;
    let mask = 1u8 << (7 - (idx & 7));
    Some((byte & mask) != 0)
}

/// Marks or frees allocation blocks `start_block..start_block+block_count` in an HFS+ MSB-first bitmap.
///
/// Returns `false` (without mutating `bmap`) if the range overflows or exceeds `bmap.len() * 8`.
pub fn hfsplus_bitmap_set_extent(
    bmap: &mut [u8],
    start_block: u32,
    block_count: u32,
    used: bool,
) -> bool {
    if block_count == 0 {
        return true;
    }
    let Some(end) = (start_block as usize).checked_add(block_count as usize) else {
        return false;
    };
    if end.div_ceil(8) > bmap.len() {
        return false;
    }
    for idx in (start_block as usize)..end {
        let mask = 1u8 << (7 - (idx & 7));
        if used {
            bmap[idx / 8] |= mask;
        } else {
            bmap[idx / 8] &= !mask;
        }
    }
    true
}

/// Counts free (`0`) allocation blocks across `0..total_blocks` in an HFS+ MSB-first bitmap.
///
/// Returns `None` if `bmap` does not contain enough bytes for `total_blocks`.
pub fn hfsplus_bitmap_count_free_blocks(bmap: &[u8], total_blocks: u32) -> Option<u32> {
    let total = total_blocks as usize;
    if bmap.len() < total.div_ceil(8) {
        return None;
    }
    let full_bytes = total / 8;
    let rem_bits = total & 7;
    let mut free: u32 = 0;
    for &b in &bmap[..full_bytes] {
        free = free.checked_add(b.count_zeros())?;
    }
    if rem_bits > 0 {
        let last = bmap[full_bytes];
        for bit in 0..rem_bits {
            if (last & (1u8 << (7 - bit))) == 0 {
                free = free.checked_add(1)?;
            }
        }
    }
    Some(free)
}

/// Scans `range_start..range_end` for the first contiguous free extent of at least `min_blocks`,
/// returning `(extent_start, full_contiguous_len)`.
fn scan_free_extent_in_range(
    bmap: &[u8],
    range_start: u32,
    range_end: u32,
    min_blocks: u32,
) -> Option<(u32, u32)> {
    let mut run_start = 0u32;
    let mut run_len = 0u32;
    let mut found = false;

    for blk in range_start..range_end {
        let idx = blk as usize;
        let is_used = (bmap[idx / 8] & (1u8 << (7 - (idx & 7)))) != 0;
        if is_used {
            if found {
                return Some((run_start, run_len));
            }
            run_len = 0;
        } else {
            if run_len == 0 {
                run_start = blk;
            }
            run_len += 1;
            if run_len >= min_blocks {
                found = true;
            }
        }
    }

    if found {
        Some((run_start, run_len))
    } else {
        None
    }
}

/// Finds a contiguous free extent of at least `min_blocks` starting from rover `start_search`
/// (`HFSPlusVolumeHeader.nextAllocation`), wrapping around to `0..start_search` if needed.
///
/// Contiguous extents do not wrap across the `total_blocks -> 0` volume boundary.
/// Returns `Some((start_block, extent_length))` on success, or `None` if no matching extent exists
/// or inputs are invalid/out of bounds.
pub fn hfsplus_bitmap_find_free_extent(
    bmap: &[u8],
    total_blocks: u32,
    start_search: u32,
    min_blocks: u32,
) -> Option<(u32, u32)> {
    if total_blocks == 0
        || min_blocks == 0
        || min_blocks > total_blocks
        || bmap.len() < (total_blocks as usize).div_ceil(8)
    {
        return None;
    }
    let start = if start_search >= total_blocks {
        0
    } else {
        start_search
    };
    if let Some(ext) = scan_free_extent_in_range(bmap, start, total_blocks, min_blocks) {
        return Some(ext);
    }
    if start > 0 {
        return scan_free_extent_in_range(bmap, 0, start, min_blocks);
    }
    None
}
