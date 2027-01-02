#![forbid(unsafe_code)]

//! Apple APFS Space Manager Free-Queue (`spaceman_free_queue_t`) delayed
//! reclamation with adjacent range coalescing and `spaceman_datazone_info_phys_t`
//! allocation-zone metadata-vs-file-data separation guard.
//!
//! Reference: Apple File System Reference (`spaceman_free_queue_t`,
//! `spaceman_free_queue_key_t`, `spaceman_datazone_info_phys_t`,
//! `spaceman_allocation_zone_info_phys_t`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub use crate::spaceman_bitmap_spec::{
    SFQ_COUNT, SFQ_IP, SFQ_MAIN, SFQ_TIER2, SM_DATAZONE_MAIN, SM_DATAZONE_TIER2,
};

/// Space Manager DataZone index for the main device (`SD_MAIN`).
pub const SD_MAIN: usize = SM_DATAZONE_MAIN;

/// Space Manager DataZone index for the tier-2 Fusion device (`SD_TIER2`).
pub const SD_TIER2: usize = SM_DATAZONE_TIER2;

/// Number of Space Manager DataZones (`SD_COUNT`).
pub const SD_COUNT: usize = 2;

/// Number of previous allocation-zone boundary slots in `spaceman_allocation_zone_info_phys_t`.
pub const SM_ALLOCZONE_NUM_PREVIOUS_BOUNDARIES: usize = 7;

/// Serialized size of `SpacemanFreeQueueKey` (`spaceman_free_queue_key_t`, 16 bytes LE).
pub const FREE_QUEUE_KEY_SIZE: usize = 16;

/// Serialized size of `SpacemanFreeQueueVal` (`spaceman_free_queue_val_t`, 8 bytes LE).
pub const FREE_QUEUE_VAL_SIZE: usize = 8;

/// Serialized size of `SpacemanFreeQueueHeader` (`spaceman_free_queue_t`, 40 bytes LE).
pub const FREE_QUEUE_HEADER_SIZE: usize = 40;

/// Serialized size of `AllocationZoneBoundaries` (16 bytes LE).
pub const ALLOC_ZONE_BOUNDARIES_SIZE: usize = 16;

/// Errors returned by APFS free-queue and datazone operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeQueueDataZoneError {
    /// Input buffer is shorter than the fixed wire size.
    Truncated,
    /// Free-queue index is out of range (`>= SFQ_COUNT`).
    InvalidQueueIndex,
    /// DataZone index is out of range (`>= SD_COUNT`).
    InvalidDataZoneIndex,
    /// Extent length is zero.
    ZeroLength,
    /// Arithmetic overflow on block address or length.
    Overflow,
    /// Range overlaps an existing free-queue entry for the same transaction ID.
    Overlap,
    /// Allocation zone boundaries are inverted or exceed device capacity.
    InvalidZoneBounds,
    /// Metadata allocation requested outside the dedicated metadata allocation zone.
    MetadataOutsideZone,
    /// File-data allocation overlaps the reserved metadata allocation zone.
    FileDataInMetadataZone,
}

/// Logical queue selector for `spaceman_free_queue_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FreeQueueKind {
    /// Internal pool (`SFQ_IP = 0`).
    InternalPool = 0,
    /// Main device (`SFQ_MAIN = 1`).
    Main = 1,
    /// Fusion HDD tier-2 device (`SFQ_TIER2 = 2`).
    Tier2 = 2,
}

impl FreeQueueKind {
    /// Converts a raw queue index (`0..3`) to `FreeQueueKind`.
    #[inline]
    pub const fn from_index(idx: usize) -> Result<Self, FreeQueueDataZoneError> {
        match idx {
            SFQ_IP => Ok(Self::InternalPool),
            SFQ_MAIN => Ok(Self::Main),
            SFQ_TIER2 => Ok(Self::Tier2),
            _ => Err(FreeQueueDataZoneError::InvalidQueueIndex),
        }
    }

    /// Returns the APFS `SFQ_*` index.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// On-disk `spaceman_free_queue_key_t` (`sfqk_xid`, `sfqk_paddr`), 16 bytes LE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpacemanFreeQueueKey {
    pub sfqk_xid: u64,
    pub sfqk_paddr: u64,
}

impl SpacemanFreeQueueKey {
    /// Encodes `(sfqk_xid, sfqk_paddr)` into a 16-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; FREE_QUEUE_KEY_SIZE] {
        let mut out = [0u8; FREE_QUEUE_KEY_SIZE];
        out[0..8].copy_from_slice(&self.sfqk_xid.to_le_bytes());
        out[8..16].copy_from_slice(&self.sfqk_paddr.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `spaceman_free_queue_key_t`.
    pub fn decode_le(buf: &[u8]) -> Result<Self, FreeQueueDataZoneError> {
        if buf.len() < FREE_QUEUE_KEY_SIZE {
            return Err(FreeQueueDataZoneError::Truncated);
        }
        Ok(Self {
            sfqk_xid: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            sfqk_paddr: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        })
    }
}

/// On-disk `spaceman_free_queue_val_t` (`u64` block count; `0` means ghost/1 block on disk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacemanFreeQueueVal(pub u64);

impl SpacemanFreeQueueVal {
    /// Returns the effective block count (`0` in raw APFS encodes a 1-block run).
    #[inline]
    pub const fn effective_blocks(self) -> u64 {
        if self.0 == 0 { 1 } else { self.0 }
    }

    /// Encodes into an 8-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; FREE_QUEUE_VAL_SIZE] {
        self.0.to_le_bytes()
    }

    /// Decodes an 8-byte little-endian `spaceman_free_queue_val_t`.
    pub fn decode_le(buf: &[u8]) -> Result<Self, FreeQueueDataZoneError> {
        if buf.len() < FREE_QUEUE_VAL_SIZE {
            return Err(FreeQueueDataZoneError::Truncated);
        }
        Ok(Self(u64::from_le_bytes(buf[0..8].try_into().unwrap())))
    }
}

/// On-disk `spaceman_free_queue_t` header (40 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpacemanFreeQueueHeader {
    pub sfq_count: u64,
    pub sfq_tree_oid: u64,
    pub sfq_oldest_xid: u64,
    pub sfq_tree_node_limit: u16,
    pub sfq_pad16: u16,
    pub sfq_pad32: u32,
    pub sfq_reserved: u64,
}

impl SpacemanFreeQueueHeader {
    /// Encodes into a 40-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; FREE_QUEUE_HEADER_SIZE] {
        let mut out = [0u8; FREE_QUEUE_HEADER_SIZE];
        out[0..8].copy_from_slice(&self.sfq_count.to_le_bytes());
        out[8..16].copy_from_slice(&self.sfq_tree_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.sfq_oldest_xid.to_le_bytes());
        out[24..26].copy_from_slice(&self.sfq_tree_node_limit.to_le_bytes());
        out[26..28].copy_from_slice(&self.sfq_pad16.to_le_bytes());
        out[28..32].copy_from_slice(&self.sfq_pad32.to_le_bytes());
        out[32..40].copy_from_slice(&self.sfq_reserved.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `spaceman_free_queue_t` header.
    pub fn decode_le(buf: &[u8]) -> Result<Self, FreeQueueDataZoneError> {
        if buf.len() < FREE_QUEUE_HEADER_SIZE {
            return Err(FreeQueueDataZoneError::Truncated);
        }
        Ok(Self {
            sfq_count: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            sfq_tree_oid: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            sfq_oldest_xid: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            sfq_tree_node_limit: u16::from_le_bytes([buf[24], buf[25]]),
            sfq_pad16: u16::from_le_bytes([buf[26], buf[27]]),
            sfq_pad32: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
            sfq_reserved: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
        })
    }
}

/// A single reclaimed physical extent drained from a free queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimedExtent {
    pub xid: u64,
    pub paddr: u64,
    pub block_count: u64,
}

/// In-memory delayed-reclamation Space Manager free queue (`spaceman_free_queue_t`).
#[derive(Debug, Clone)]
pub struct SpacemanFreeQueue {
    kind: FreeQueueKind,
    header: SpacemanFreeQueueHeader,
    entries: BTreeMap<SpacemanFreeQueueKey, u64>,
    total_blocks: u64,
}

impl SpacemanFreeQueue {
    /// Creates an empty free queue for the given `SFQ_*` device tier.
    pub fn new(kind: FreeQueueKind, tree_oid: u64, tree_node_limit: u16) -> Self {
        Self {
            kind,
            header: SpacemanFreeQueueHeader {
                sfq_tree_oid: tree_oid,
                sfq_tree_node_limit: tree_node_limit,
                ..Default::default()
            },
            entries: BTreeMap::new(),
            total_blocks: 0,
        }
    }

    /// Returns the queue tier (`SFQ_IP`, `SFQ_MAIN`, or `SFQ_TIER2`).
    #[inline]
    pub const fn kind(&self) -> FreeQueueKind {
        self.kind
    }

    /// Returns the oldest unreclaimed transaction ID in the queue, if non-empty.
    #[inline]
    pub fn oldest_unreclaimed_xid(&self) -> Option<u64> {
        self.entries.keys().next().map(|k| k.sfqk_xid)
    }

    /// Returns the number of coalesced extent entries currently queued.
    #[inline]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the total number of blocks queued across all entries.
    #[inline]
    pub const fn total_queued_blocks(&self) -> u64 {
        self.total_blocks
    }

    /// Returns a snapshot of the synchronized on-disk `spaceman_free_queue_t` header.
    #[inline]
    pub const fn header(&self) -> SpacemanFreeQueueHeader {
        self.header
    }

    /// Returns an iterator over all queued `(key, block_count)` pairs in APFS key order.
    pub fn iter(&self) -> impl Iterator<Item = (SpacemanFreeQueueKey, u64)> + '_ {
        self.entries.iter().map(|(&k, &v)| (k, v))
    }

    /// Inserts a freed physical range `(xid, paddr, block_count)` and coalesces
    /// adjacent ranges belonging to the **same** transaction ID `xid`.
    ///
    /// Rejects zero-length ranges, address overflows, and overlapping ranges
    /// within the same `xid`.
    pub fn enqueue_free_range(
        &mut self,
        xid: u64,
        paddr: u64,
        block_count: u64,
    ) -> Result<(), FreeQueueDataZoneError> {
        if block_count == 0 {
            return Err(FreeQueueDataZoneError::ZeroLength);
        }
        let mut new_start = paddr;
        let mut new_end = paddr.checked_add(block_count).ok_or(FreeQueueDataZoneError::Overflow)?;
        let target_key = SpacemanFreeQueueKey { sfqk_xid: xid, sfqk_paddr: paddr };
        let mut merge_keys: Vec<SpacemanFreeQueueKey> = Vec::new();

        // Check immediate predecessor with the same xid.
        if let Some((&prev_k, &prev_len)) = self.entries.range(..target_key).next_back() {
            if prev_k.sfqk_xid == xid {
                let prev_end = prev_k.sfqk_paddr.checked_add(prev_len).ok_or(FreeQueueDataZoneError::Overflow)?;
                if prev_end > new_start {
                    return Err(FreeQueueDataZoneError::Overlap);
                }
                if prev_end == new_start {
                    new_start = prev_k.sfqk_paddr;
                    merge_keys.push(prev_k);
                }
            }
        }

        // Check entry at exact key and immediate successor(s) with the same xid.
        for (&next_k, &next_len) in self.entries.range(target_key..) {
            if next_k.sfqk_xid != xid { break; }
            let next_end = next_k.sfqk_paddr.checked_add(next_len).ok_or(FreeQueueDataZoneError::Overflow)?;
            if next_k.sfqk_paddr < new_end {
                return Err(FreeQueueDataZoneError::Overlap);
            }
            if next_k.sfqk_paddr == new_end {
                new_end = next_end;
                merge_keys.push(next_k);
            } else {
                break;
            }
        }

        let mut removed_blocks = 0u64;
        for k in merge_keys {
            if let Some(len) = self.entries.remove(&k) {
                removed_blocks = removed_blocks.saturating_add(len);
            }
        }
        let merged_len = new_end.checked_sub(new_start).ok_or(FreeQueueDataZoneError::Overflow)?;
        self.entries.insert(SpacemanFreeQueueKey { sfqk_xid: xid, sfqk_paddr: new_start }, merged_len);
        self.total_blocks = self.total_blocks.saturating_sub(removed_blocks).saturating_add(merged_len);
        self.sync_header();
        Ok(())
    }

    /// Drains all entries strictly eligible for bitmap reclamation:
    /// `sfqk_xid <= oldest_pinned_xid`.
    ///
    /// Entries with `sfqk_xid > oldest_pinned_xid` remain queued so active
    /// checkpoints or snapshots referencing those blocks are never corrupted.
    pub fn drain_reclaimable(&mut self, oldest_pinned_xid: u64) -> Vec<ReclaimedExtent> {
        let cutoff = SpacemanFreeQueueKey { sfqk_xid: oldest_pinned_xid, sfqk_paddr: u64::MAX };
        let keys_to_drain: Vec<SpacemanFreeQueueKey> =
            self.entries.range(..=cutoff).map(|(&k, _)| k).collect();
        let mut drained = Vec::with_capacity(keys_to_drain.len());
        for k in keys_to_drain {
            if let Some(block_count) = self.entries.remove(&k) {
                self.total_blocks = self.total_blocks.saturating_sub(block_count);
                drained.push(ReclaimedExtent { xid: k.sfqk_xid, paddr: k.sfqk_paddr, block_count });
            }
        }
        self.sync_header();
        drained
    }

    fn sync_header(&mut self) {
        self.header.sfq_count = self.total_blocks;
        self.header.sfq_oldest_xid = self.oldest_unreclaimed_xid().unwrap_or(0);
    }
}

/// Container holding all three APFS Space Manager free queues (`SFQ_IP`, `SFQ_MAIN`, `SFQ_TIER2`).
#[derive(Debug, Clone)]
pub struct SpacemanFreeQueueSet {
    pub queues: [SpacemanFreeQueue; SFQ_COUNT],
}

impl SpacemanFreeQueueSet {
    /// Creates a new set of three empty free queues.
    pub fn new(tree_oids: [u64; SFQ_COUNT], tree_node_limit: u16) -> Self {
        Self {
            queues: [
                SpacemanFreeQueue::new(FreeQueueKind::InternalPool, tree_oids[SFQ_IP], tree_node_limit),
                SpacemanFreeQueue::new(FreeQueueKind::Main, tree_oids[SFQ_MAIN], tree_node_limit),
                SpacemanFreeQueue::new(FreeQueueKind::Tier2, tree_oids[SFQ_TIER2], tree_node_limit),
            ],
        }
    }

    /// Returns a mutable reference to queue `idx` (`SFQ_IP`, `SFQ_MAIN`, or `SFQ_TIER2`).
    pub fn get_mut(
        &mut self,
        idx: usize,
    ) -> Result<&mut SpacemanFreeQueue, FreeQueueDataZoneError> {
        if idx >= SFQ_COUNT {
            return Err(FreeQueueDataZoneError::InvalidQueueIndex);
        }
        Ok(&mut self.queues[idx])
    }
}

/// On-disk `spaceman_allocation_zone_boundaries_t` (`[az_zone_start, az_zone_end)`), 16 bytes LE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocationZoneBoundaries {
    pub az_zone_start: u64,
    pub az_zone_end: u64,
}

impl AllocationZoneBoundaries {
    /// Encodes into a 16-byte little-endian buffer.
    pub fn encode_le(&self) -> [u8; ALLOC_ZONE_BOUNDARIES_SIZE] {
        let mut out = [0u8; ALLOC_ZONE_BOUNDARIES_SIZE];
        out[0..8].copy_from_slice(&self.az_zone_start.to_le_bytes());
        out[8..16].copy_from_slice(&self.az_zone_end.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `spaceman_allocation_zone_boundaries_t`.
    pub fn decode_le(buf: &[u8]) -> Result<Self, FreeQueueDataZoneError> {
        if buf.len() < ALLOC_ZONE_BOUNDARIES_SIZE {
            return Err(FreeQueueDataZoneError::Truncated);
        }
        Ok(Self {
            az_zone_start: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            az_zone_end: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        })
    }

    /// Returns `true` if `[paddr, paddr + len)` lies completely within `[az_zone_start, az_zone_end)`.
    pub fn contains_range(&self, paddr: u64, block_count: u64) -> Result<bool, FreeQueueDataZoneError> {
        let end = paddr.checked_add(block_count).ok_or(FreeQueueDataZoneError::Overflow)?;
        Ok(paddr >= self.az_zone_start && end <= self.az_zone_end)
    }

    /// Returns `true` if `[paddr, paddr + len)` overlaps `[az_zone_start, az_zone_end)`.
    pub fn overlaps_range(&self, paddr: u64, block_count: u64) -> Result<bool, FreeQueueDataZoneError> {
        if block_count == 0 || self.az_zone_start >= self.az_zone_end {
            return Ok(false);
        }
        let end = paddr
            .checked_add(block_count)
            .ok_or(FreeQueueDataZoneError::Overflow)?;
        Ok(paddr < self.az_zone_end && end > self.az_zone_start)
    }
}

/// On-disk `spaceman_allocation_zone_info_phys_t` tracking the active zone and 7 historical bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocationZoneInfoPhys {
    pub az_current_boundaries: AllocationZoneBoundaries,
    pub az_previous_boundaries: [AllocationZoneBoundaries; SM_ALLOCZONE_NUM_PREVIOUS_BOUNDARIES],
    pub az_zone_id: u16,
    pub az_previous_boundary_index: u16,
    pub az_reserved: u32,
}

impl AllocationZoneInfoPhys {
    /// Creates a new validated allocation-zone record bounded by `dev_block_count`.
    pub fn new(
        zone_id: u16,
        az_zone_start: u64,
        az_zone_end: u64,
        dev_block_count: u64,
    ) -> Result<Self, FreeQueueDataZoneError> {
        if az_zone_start > az_zone_end || az_zone_end > dev_block_count {
            return Err(FreeQueueDataZoneError::InvalidZoneBounds);
        }
        Ok(Self {
            az_current_boundaries: AllocationZoneBoundaries {
                az_zone_start,
                az_zone_end,
            },
            az_previous_boundaries: [AllocationZoneBoundaries::default();
                SM_ALLOCZONE_NUM_PREVIOUS_BOUNDARIES],
            az_zone_id: zone_id,
            az_previous_boundary_index: 0,
            az_reserved: 0,
        })
    }

    /// Rotates the current zone boundaries into the 7-entry history ring and installs new bounds.
    pub fn rotate_boundaries(
        &mut self,
        new_start: u64,
        new_end: u64,
        dev_block_count: u64,
    ) -> Result<(), FreeQueueDataZoneError> {
        if new_start > new_end || new_end > dev_block_count {
            return Err(FreeQueueDataZoneError::InvalidZoneBounds);
        }
        let idx = (self.az_previous_boundary_index as usize) % SM_ALLOCZONE_NUM_PREVIOUS_BOUNDARIES;
        self.az_previous_boundaries[idx] = self.az_current_boundaries;
        self.az_previous_boundary_index =
            ((idx + 1) % SM_ALLOCZONE_NUM_PREVIOUS_BOUNDARIES) as u16;
        self.az_current_boundaries = AllocationZoneBoundaries {
            az_zone_start: new_start,
            az_zone_end: new_end,
        };
        Ok(())
    }
}

/// Classification of an APFS physical allocation request for DataZone isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationClass {
    /// Filesystem/container metadata (must reside inside `[az_zone_start, az_zone_end)`).
    Metadata,
    /// User file data (must not overlap the reserved metadata zone `[az_zone_start, az_zone_end)`).
    FileData,
}

/// On-disk `spaceman_datazone_info_phys_t` enforcing metadata-vs-file-data separation
/// for `SD_MAIN` and `SD_TIER2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacemanDataZoneInfoPhys {
    pub sdi_zones: [AllocationZoneInfoPhys; SD_COUNT],
    pub dev_block_counts: [u64; SD_COUNT],
}

impl SpacemanDataZoneInfoPhys {
    /// Creates a new DataZone descriptor for `SD_MAIN` (and optional `SD_TIER2`).
    pub fn new(
        main_dev_blocks: u64,
        main_meta_start: u64,
        main_meta_end: u64,
        tier2_dev_blocks: u64,
        tier2_meta_start: u64,
        tier2_meta_end: u64,
    ) -> Result<Self, FreeQueueDataZoneError> {
        let main = AllocationZoneInfoPhys::new(0, main_meta_start, main_meta_end, main_dev_blocks)?;
        let tier2 =
            AllocationZoneInfoPhys::new(1, tier2_meta_start, tier2_meta_end, tier2_dev_blocks)?;
        Ok(Self {
            sdi_zones: [main, tier2],
            dev_block_counts: [main_dev_blocks, tier2_dev_blocks],
        })
    }

    /// Validates that `[paddr, paddr + block_count)` obeys the metadata-vs-file-data
    /// separation invariant on device tier `datazone_idx` (`SD_MAIN` or `SD_TIER2`).
    pub fn validate_allocation(
        &self,
        datazone_idx: usize,
        class: AllocationClass,
        paddr: u64,
        block_count: u64,
    ) -> Result<(), FreeQueueDataZoneError> {
        if datazone_idx >= SD_COUNT {
            return Err(FreeQueueDataZoneError::InvalidDataZoneIndex);
        }
        if block_count == 0 {
            return Err(FreeQueueDataZoneError::ZeroLength);
        }
        let end = paddr
            .checked_add(block_count)
            .ok_or(FreeQueueDataZoneError::Overflow)?;
        if end > self.dev_block_counts[datazone_idx] {
            return Err(FreeQueueDataZoneError::InvalidZoneBounds);
        }
        let bounds = self.sdi_zones[datazone_idx].az_current_boundaries;
        match class {
            AllocationClass::Metadata => {
                if !bounds.contains_range(paddr, block_count)? {
                    return Err(FreeQueueDataZoneError::MetadataOutsideZone);
                }
            }
            AllocationClass::FileData => {
                if bounds.overlaps_range(paddr, block_count)? {
                    return Err(FreeQueueDataZoneError::FileDataInMetadataZone);
                }
            }
        }
        Ok(())
    }
}
