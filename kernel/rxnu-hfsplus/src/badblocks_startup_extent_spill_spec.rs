#![forbid(unsafe_code)]

//! Apple TN1150 HFS+ Special CNIDs (`kHFSBadBlockFileID = 5`, `kHFSStartupFileID = 7`),
//! defect-block extent remapper (marking bad physical blocks in `BadBlockFile` +
//! allocation bitmap to prevent reuse), and full file fork growth/truncate planner
//! across inline 8-entry `HFSPlusExtentRecord` and `ExtentsOverflowFile` B-Tree records.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

pub use crate::consts::{
    HFS_BAD_BLOCK_FILE_ID, HFS_EXTENTS_FILE_ID, HFS_EXTENT_DATA_FORK, HFS_EXTENT_RESOURCE_FORK,
    HFS_STARTUP_FILE_ID, HFS_VOL_SPARED_BLOCKS_MASK,
};
pub use crate::extents_overflow_spec::{
    HFSPlusExtentKeyWire, HFSPlusExtentRecordWire, HFS_PLUS_EXTENT_DESCRIPTORS,
};

/// Reserved CNID for the HFS+ Bad Blocks File (`kHFSBadBlockFileID = 5`).
#[allow(non_upper_case_globals)]
pub const kHFSBadBlockFileID: u32 = HFS_BAD_BLOCK_FILE_ID;

/// Reserved CNID for the HFS+ Startup File (`kHFSStartupFileID = 7`).
#[allow(non_upper_case_globals)]
pub const kHFSStartupFileID: u32 = HFS_STARTUP_FILE_ID;

/// Errors returned by HFS+ bad-block remapping, startup-file validation, and extent planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadBlockExtentPlanError {
    /// Physical extent length or requested block count is zero.
    ZeroBlockCount,
    /// Physical extent falls outside `[0, total_blocks)`.
    OutOfBounds,
    /// Arithmetic overflow on block index or count.
    Overflow,
    /// Attempted to append a physical run that contains a known bad/defect block.
    ContainsBadBlock,
    /// Not enough contiguous or free non-defect blocks available.
    NoSpace,
    /// Extent descriptors overlap inside a `StartupFile` validation check.
    OverlappingExtent,
    /// Invalid fork type (expected `0x00` data or `0xFF` resource).
    InvalidForkType,
}

/// Validates a `StartupFile` (`kHFSStartupFileID = 7`) extent record for non-zero,
/// in-bounds, non-overlapping descriptors and returns its total allocated block count.
pub fn validate_startup_file_extents(
    record: &HFSPlusExtentRecordWire,
    total_blocks: u32,
) -> Result<u32, BadBlockExtentPlanError> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut total = 0u32;
    for &(start, count) in &record.extents {
        if count == 0 {
            continue;
        }
        let end = start
            .checked_add(count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;
        if end > total_blocks {
            return Err(BadBlockExtentPlanError::OutOfBounds);
        }
        total = total
            .checked_add(count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(BadBlockExtentPlanError::OverlappingExtent);
        }
    }
    Ok(total)
}

/// Full fork extent planner managing the 8-entry inline `HFSPlusExtentRecord`
/// and spilling runs `>= 8` into `ExtentsOverflowFile` B-Tree records keyed by
/// `(forkType, fileID, startBlock)`.
#[derive(Debug, Clone)]
pub struct ForkExtentPlanner {
    pub file_id: u32,
    pub fork_type: u8,
    pub inline_extents: HFSPlusExtentRecordWire,
    pub overflow_records: BTreeMap<HFSPlusExtentKeyWire, HFSPlusExtentRecordWire>,
    total_blocks: u32,
}

impl ForkExtentPlanner {
    /// Creates an empty extent planner for `(file_id, fork_type)`.
    pub fn new(file_id: u32, fork_type: u8) -> Result<Self, BadBlockExtentPlanError> {
        if fork_type != HFS_EXTENT_DATA_FORK && fork_type != HFS_EXTENT_RESOURCE_FORK {
            return Err(BadBlockExtentPlanError::InvalidForkType);
        }
        Ok(Self {
            file_id,
            fork_type,
            inline_extents: HFSPlusExtentRecordWire::default(),
            overflow_records: BTreeMap::new(),
            total_blocks: 0,
        })
    }

    /// Returns total logical blocks currently mapped across inline + overflow extents.
    #[inline]
    pub const fn total_blocks(&self) -> u32 {
        self.total_blocks
    }

    /// Returns the number of `ExtentsOverflowFile` B-Tree records currently allocated.
    #[inline]
    pub fn overflow_record_count(&self) -> usize {
        self.overflow_records.len()
    }

    /// Returns the total number of non-empty extent descriptors across inline + overflow records.
    pub fn total_extent_count(&self) -> usize {
        let inline = self
            .inline_extents
            .extents
            .iter()
            .filter(|&&(_, c)| c > 0)
            .count();
        let overflow: usize = self
            .overflow_records
            .values()
            .map(|r| r.extents.iter().filter(|&&(_, c)| c > 0).count())
            .sum();
        inline + overflow
    }

    /// Appends a physical run `(phys_start, block_count)`:
    /// - Coalesces with the previous descriptor if physically contiguous.
    /// - Uses the first empty slot in `inline_extents[0..8]` if available.
    /// - Spills into `ExtentsOverflowFile` B-Tree records once inline slots are full.
    pub fn append_run(
        &mut self,
        phys_start: u32,
        block_count: u32,
    ) -> Result<(), BadBlockExtentPlanError> {
        if block_count == 0 {
            return Err(BadBlockExtentPlanError::ZeroBlockCount);
        }
        let _ = phys_start
            .checked_add(block_count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;
        let new_total = self
            .total_blocks
            .checked_add(block_count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;

        // Try coalescing with the tail descriptor of the last overflow record.
        if let Some((_, last_rec)) = self.overflow_records.iter_mut().next_back() {
            if let Some(pos) = last_rec.extents.iter().rposition(|&(_, c)| c > 0) {
                let (s, c) = last_rec.extents[pos];
                if s.checked_add(c) == Some(phys_start) {
                    last_rec.extents[pos].1 = c
                        .checked_add(block_count)
                        .ok_or(BadBlockExtentPlanError::Overflow)?;
                    self.total_blocks = new_total;
                    return Ok(());
                }
                if pos + 1 < HFS_PLUS_EXTENT_DESCRIPTORS {
                    last_rec.extents[pos + 1] = (phys_start, block_count);
                    self.total_blocks = new_total;
                    return Ok(());
                }
                // Overflow record is full; allocate a new overflow record at current logical block.
                let mut rec = HFSPlusExtentRecordWire::default();
                rec.extents[0] = (phys_start, block_count);
                let key = HFSPlusExtentKeyWire {
                    fork_type: self.fork_type,
                    file_id: self.file_id,
                    start_block: self.total_blocks,
                };
                self.overflow_records.insert(key, rec);
                self.total_blocks = new_total;
                return Ok(());
            }
        }

        // No overflow records yet: try coalescing with or filling inline_extents[0..8].
        if let Some(last_pos) = self.inline_extents.extents.iter().rposition(|&(_, c)| c > 0) {
            let (s, c) = self.inline_extents.extents[last_pos];
            if s.checked_add(c) == Some(phys_start) {
                self.inline_extents.extents[last_pos].1 = c
                    .checked_add(block_count)
                    .ok_or(BadBlockExtentPlanError::Overflow)?;
                self.total_blocks = new_total;
                return Ok(());
            }
            if last_pos + 1 < HFS_PLUS_EXTENT_DESCRIPTORS {
                self.inline_extents.extents[last_pos + 1] = (phys_start, block_count);
                self.total_blocks = new_total;
                return Ok(());
            }
            // All 8 inline slots occupied: spill into ExtentsOverflowFile!
            let mut rec = HFSPlusExtentRecordWire::default();
            rec.extents[0] = (phys_start, block_count);
            let key = HFSPlusExtentKeyWire {
                fork_type: self.fork_type,
                file_id: self.file_id,
                start_block: self.total_blocks,
            };
            self.overflow_records.insert(key, rec);
            self.total_blocks = new_total;
            return Ok(());
        }

        // Fork is completely empty: write inline slot 0.
        self.inline_extents.extents[0] = (phys_start, block_count);
        self.total_blocks = new_total;
        Ok(())
    }

    /// Truncates the fork down to `target_blocks`, reclaiming overflow records
    /// and descriptors in reverse order and returning all freed physical runs.
    pub fn truncate_to_blocks(&mut self, target_blocks: u32) -> Vec<(u32, u32)> {
        let mut freed = Vec::new();
        if target_blocks >= self.total_blocks {
            return freed;
        }
        let mut to_remove = self.total_blocks - target_blocks;

        // 1. Drain overflow records in reverse key order.
        let overflow_keys: Vec<HFSPlusExtentKeyWire> =
            self.overflow_records.keys().rev().copied().collect();
        for key in overflow_keys {
            if to_remove == 0 {
                break;
            }
            let mut drop_record = false;
            if let Some(rec) = self.overflow_records.get_mut(&key) {
                for slot in rec.extents.iter_mut().rev() {
                    if to_remove == 0 {
                        break;
                    }
                    let (start, count) = *slot;
                    if count == 0 {
                        continue;
                    }
                    if count <= to_remove {
                        freed.push((start, count));
                        *slot = (0, 0);
                        to_remove -= count;
                    } else {
                        let new_count = count - to_remove;
                        freed.push((start + new_count, to_remove));
                        slot.1 = new_count;
                        to_remove = 0;
                    }
                }
                drop_record = rec.extents.iter().all(|&(_, c)| c == 0);
            }
            if drop_record {
                self.overflow_records.remove(&key);
            }
        }

        // 2. Drain inline descriptors in reverse slot order.
        for slot in self.inline_extents.extents.iter_mut().rev() {
            if to_remove == 0 {
                break;
            }
            let (start, count) = *slot;
            if count == 0 {
                continue;
            }
            if count <= to_remove {
                freed.push((start, count));
                *slot = (0, 0);
                to_remove -= count;
            } else {
                let new_count = count - to_remove;
                freed.push((start + new_count, to_remove));
                slot.1 = new_count;
                to_remove = 0;
            }
        }

        self.total_blocks = target_blocks;
        freed
    }

    /// Resolves a logical block index to its physical allocation block across
    /// inline and overflow extent records.
    pub fn resolve_logical_block(&self, logical_block: u32) -> Option<u32> {
        fn lookup_in_record(rec: &HFSPlusExtentRecordWire, mut rel: u32) -> Option<u32> {
            for &(start, count) in &rec.extents {
                if count == 0 {
                    continue;
                }
                if rel < count {
                    return start.checked_add(rel);
                }
                rel -= count;
            }
            None
        }

        if logical_block >= self.total_blocks {
            return None;
        }
        if let Some(phys) = lookup_in_record(&self.inline_extents, logical_block) {
            return Some(phys);
        }
        for (&key, rec) in &self.overflow_records {
            if logical_block >= key.start_block {
                let rel = logical_block - key.start_block;
                if let Some(phys) = lookup_in_record(rec, rel) {
                    return Some(phys);
                }
            }
        }
        None
    }
}

/// Defect-block extent remapper pairing the HFS+ `BadBlockFile` (`CNID=5`)
/// with an allocation bitmap to permanently prevent reuse of bad blocks.
#[derive(Debug, Clone)]
pub struct BadBlockRemapper {
    total_blocks: u32,
    /// Allocation bitmap (`1` = allocated/reserved/bad, `0` = free).
    alloc_bitmap: Vec<u64>,
    /// Dedicated bad-block bitmap (`1` = defective physical block).
    bad_bitmap: Vec<u64>,
    /// `BadBlockFile` (`CNID=5`, data fork) extent planner.
    pub bad_block_file: ForkExtentPlanner,
    /// Volume attributes flags (sets `HFS_VOL_SPARED_BLOCKS_MASK` when bad blocks exist).
    pub volume_attributes: u32,
}

impl BadBlockRemapper {
    /// Creates a new remapper covering `total_blocks` allocation blocks.
    pub fn new(total_blocks: u32) -> Self {
        let words = ((total_blocks as usize) + 63) / 64;
        Self {
            total_blocks,
            alloc_bitmap: vec![0u64; words],
            bad_bitmap: vec![0u64; words],
            bad_block_file: ForkExtentPlanner {
                file_id: HFS_BAD_BLOCK_FILE_ID,
                fork_type: HFS_EXTENT_DATA_FORK,
                inline_extents: HFSPlusExtentRecordWire::default(),
                overflow_records: BTreeMap::new(),
                total_blocks: 0,
            },
            volume_attributes: 0,
        }
    }

    #[inline]
    fn is_bit_set(words: &[u64], block: u32) -> bool {
        let idx = (block as usize) / 64;
        let bit = (block as usize) % 64;
        (words[idx] & (1u64 << bit)) != 0
    }

    #[inline]
    fn set_bit(words: &mut [u64], block: u32) {
        let idx = (block as usize) / 64;
        let bit = (block as usize) % 64;
        words[idx] |= 1u64 << bit;
    }

    #[inline]
    fn clear_bit(words: &mut [u64], block: u32) {
        let idx = (block as usize) / 64;
        let bit = (block as usize) % 64;
        words[idx] &= !(1u64 << bit);
    }

    /// Returns `true` if `block` is marked defective in `BadBlockFile`.
    pub fn is_bad_block(&self, block: u32) -> bool {
        block < self.total_blocks && Self::is_bit_set(&self.bad_bitmap, block)
    }

    /// Returns `true` if `block` is currently marked allocated or defective.
    pub fn is_allocated(&self, block: u32) -> bool {
        block >= self.total_blocks || Self::is_bit_set(&self.alloc_bitmap, block)
    }

    /// Marks `[start_block, start_block + block_count)` as defective in both the
    /// `BadBlockFile` (`CNID=5`) extent records and the allocation bitmap, and sets
    /// `HFS_VOL_SPARED_BLOCKS_MASK`.
    pub fn mark_bad_extent(
        &mut self,
        start_block: u32,
        block_count: u32,
    ) -> Result<(), BadBlockExtentPlanError> {
        if block_count == 0 {
            return Err(BadBlockExtentPlanError::ZeroBlockCount);
        }
        let end = start_block
            .checked_add(block_count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;
        if end > self.total_blocks {
            return Err(BadBlockExtentPlanError::OutOfBounds);
        }
        self.bad_block_file.append_run(start_block, block_count)?;
        for b in start_block..end {
            Self::set_bit(&mut self.bad_bitmap, b);
            Self::set_bit(&mut self.alloc_bitmap, b);
        }
        self.volume_attributes |= HFS_VOL_SPARED_BLOCKS_MASK;
        Ok(())
    }

    /// Allocates `count` free non-defective physical blocks (preferring contiguous runs,
    /// falling back to multiple runs while strictly skipping every bad/allocated block).
    pub fn allocate_non_bad_runs(
        &mut self,
        count: u32,
    ) -> Result<Vec<(u32, u32)>, BadBlockExtentPlanError> {
        if count == 0 {
            return Err(BadBlockExtentPlanError::ZeroBlockCount);
        }
        let mut remaining = count;
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut b = 0u32;
        while b < self.total_blocks && remaining > 0 {
            if self.is_allocated(b) {
                b += 1;
                continue;
            }
            let run_start = b;
            let mut run_len = 0u32;
            while b < self.total_blocks && remaining > 0 && !self.is_allocated(b) {
                Self::set_bit(&mut self.alloc_bitmap, b);
                b += 1;
                run_len += 1;
                remaining -= 1;
            }
            runs.push((run_start, run_len));
        }
        if remaining > 0 {
            // Roll back partial allocation on NoSpace.
            for &(s, c) in &runs {
                for blk in s..s + c {
                    Self::clear_bit(&mut self.alloc_bitmap, blk);
                }
            }
            return Err(BadBlockExtentPlanError::NoSpace);
        }
        Ok(runs)
    }

    /// Frees physical runs back to the allocation bitmap, silently preserving any
    /// defective block so bad blocks can never re-enter the free pool.
    pub fn free_runs(&mut self, runs: &[(u32, u32)]) {
        for &(start, count) in runs {
            let end = start.saturating_add(count).min(self.total_blocks);
            for b in start..end {
                if !self.is_bad_block(b) {
                    Self::clear_bit(&mut self.alloc_bitmap, b);
                }
            }
        }
    }

    /// Appends `(phys_start, block_count)` to `planner` only after verifying it
    /// contains zero defective blocks.
    pub fn append_checked_run(
        &self,
        planner: &mut ForkExtentPlanner,
        phys_start: u32,
        block_count: u32,
    ) -> Result<(), BadBlockExtentPlanError> {
        let end = phys_start
            .checked_add(block_count)
            .ok_or(BadBlockExtentPlanError::Overflow)?;
        if end > self.total_blocks {
            return Err(BadBlockExtentPlanError::OutOfBounds);
        }
        for b in phys_start..end {
            if self.is_bad_block(b) {
                return Err(BadBlockExtentPlanError::ContainsBadBlock);
            }
        }
        planner.append_run(phys_start, block_count)
    }
}
