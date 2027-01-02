#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `vm_reclaim`, `vm_dyld_pager`,
//! `vm_purgeable`, and `vm_sanitize_telemetry`.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

// 1. Deferred VM Reclamation (`osfmk/mach/vm_reclaim.h`, `osfmk/vm/vm_reclaim_xnu.h`)
pub const VM_RECLAIM_FREE: u8 = 1;
pub const VM_RECLAIM_DEALLOCATE: u8 = 2;

pub const VM_RECLAIM_UNRECLAIMED: u32 = 1;
pub const VM_RECLAIM_FREED: u32 = 2;
pub const VM_RECLAIM_DEALLOCATED: u32 = 3;
pub const VM_RECLAIM_BUSY: u32 = 4;

pub const VM_RECLAIM_ID_NULL: u64 = u64::MAX;
pub const VM_RECLAIM_REGION_SIZE_MAX: u64 = u32::MAX as u64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmReclaimRingIndices {
    pub head: u64,
    pub tail: u64,
    pub busy: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmReclaimEntryWire {
    pub address: u64,
    pub size: u32,
    pub behavior: u8,
}

impl VmReclaimEntryWire {
    pub const fn new(address: u64, size: u32, behavior: u8) -> Self {
        Self { address, size, behavior }
    }

    pub const fn is_valid_behavior(&self) -> bool {
        self.behavior == VM_RECLAIM_FREE || self.behavior == VM_RECLAIM_DEALLOCATE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmReclaimRingModel {
    capacity: usize,
    watermark: usize,
    indices: VmReclaimRingIndices,
    entries: Vec<VmReclaimEntryWire>,
    bytes_reclaimed: u64,
}

impl VmReclaimRingModel {
    pub fn new(capacity: usize, watermark: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            watermark: watermark.min(cap),
            indices: VmReclaimRingIndices::default(),
            entries: alloc::vec![VmReclaimEntryWire::new(0, 0, VM_RECLAIM_FREE); cap],
            bytes_reclaimed: 0,
        }
    }

    pub const fn indices(&self) -> VmReclaimRingIndices { self.indices }
    pub const fn bytes_reclaimed(&self) -> u64 { self.bytes_reclaimed }

    pub fn pending_count(&self) -> usize {
        self.indices.tail.saturating_sub(self.indices.head) as usize
    }

    pub fn above_watermark(&self) -> bool {
        self.pending_count() >= self.watermark
    }

    pub fn push(&mut self, entry: VmReclaimEntryWire) -> Option<u64> {
        if !entry.is_valid_behavior() || self.pending_count() >= self.capacity {
            return None;
        }
        let id = self.indices.tail;
        let slot = (id as usize) % self.capacity;
        self.entries[slot] = entry;
        self.indices.tail = self.indices.tail.wrapping_add(1);
        Some(id)
    }

    /// Cancels an un-reclaimed entry strictly ahead of `busy` (userspace reuse guard).
    pub fn try_cancel(&mut self, id: u64) -> bool {
        if id < self.indices.busy || id >= self.indices.tail {
            return false;
        }
        let slot = (id as usize) % self.capacity;
        self.entries[slot] = VmReclaimEntryWire::new(0, 0, VM_RECLAIM_FREE);
        true
    }

    /// Drains up to `max_entries` from `[head..tail)`, advancing `busy` while claiming.
    pub fn drain(&mut self, max_entries: usize) -> Vec<VmReclaimEntryWire> {
        let avail = self.pending_count();
        let count = avail.min(max_entries);
        let mut drained = Vec::with_capacity(count);
        for _ in 0..count {
            let idx = self.indices.head;
            if idx < self.indices.busy {
                break;
            }
            self.indices.busy = idx.wrapping_add(1);
            let slot = (idx as usize) % self.capacity;
            let entry = self.entries[slot];
            if entry.address != 0 && entry.size != 0 {
                self.bytes_reclaimed = self.bytes_reclaimed.saturating_add(entry.size as u64);
                drained.push(entry);
            }
            self.indices.head = idx.wrapping_add(1);
        }
        drained
    }
}

// 2. Dyld Linking Pager (`osfmk/mach/dyld_pager.h`, `osfmk/vm/vm_dyld_pager.h`)
pub const MWL_INFO_VERS: u32 = 7;
pub const MWL_MAX_REGION_COUNT: usize = 5;
pub const DYLD_VM_END_MWL: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldPagerLinkInfoHeader {
    pub mwli_version: u32,
    pub mwli_page_size: u16,
    pub mwli_pointer_format: u16,
    pub mwli_binds_offset: u32,
    pub mwli_binds_count: u32,
    pub mwli_chains_offset: u32,
    pub mwli_chains_size: u32,
    pub mwli_slide: u64,
    pub mwli_image_address: u64,
}

impl DyldPagerLinkInfoHeader {
    pub const fn is_valid(&self) -> bool {
        self.mwli_version == MWL_INFO_VERS
            && (self.mwli_page_size == 0x1000 || self.mwli_page_size == 0x4000)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldFixupError {
    StartOutOfBounds,
    UnalignedOffset,
    CycleOrTooManyFixups,
    BindOutOfRange,
}

/// Applies 64-bit chained rebase fixups inside a page (bounds-, stride-, and cycle-checked).
///
/// Chained entry encoding (little-endian `u64`):
/// - bit 63: `1` = bind (ordinal in low 24 bits), `0` = rebase (target offset in low 36 bits)
/// - bits 51..=62 (`12` bits): `next` stride count (`0` terminates the chain)
/// `stride` must be `4` or `8` bytes.
pub fn apply_dyld_pager_v2_rebase_chain(
    page: &mut [u8],
    page_start_offset: usize,
    stride: usize,
    base_address: u64,
    slide: u64,
    binds: &[u64],
) -> Result<usize, DyldFixupError> {
    if stride != 4 && stride != 8 {
        return Err(DyldFixupError::UnalignedOffset);
    }
    if (page_start_offset % stride) != 0 || page_start_offset + 8 > page.len() {
        return Err(DyldFixupError::StartOutOfBounds);
    }

    let max_steps = (page.len() / stride) + 1;
    let mut offset = page_start_offset;
    let mut applied = 0usize;

    for _ in 0..max_steps {
        if offset + 8 > page.len() {
            return Err(DyldFixupError::StartOutOfBounds);
        }
        let raw = u64::from_le_bytes(page[offset..offset + 8].try_into().unwrap());
        let is_bind = (raw >> 63) != 0;
        let next = ((raw >> 51) & 0x0fff) as usize;

        let patched = if is_bind {
            let ordinal = (raw & 0x00ff_ffff) as usize;
            let Some(&addr) = binds.get(ordinal) else {
                return Err(DyldFixupError::BindOutOfRange);
            };
            addr
        } else {
            let target_off = raw & 0x000f_ffff_ffff;
            base_address.wrapping_add(target_off).wrapping_add(slide)
        };

        page[offset..offset + 8].copy_from_slice(&patched.to_le_bytes());
        applied += 1;

        if next == 0 {
            return Ok(applied);
        }
        let step = next.checked_mul(stride).ok_or(DyldFixupError::StartOutOfBounds)?;
        offset = offset.checked_add(step).ok_or(DyldFixupError::StartOutOfBounds)?;
    }
    Err(DyldFixupError::CycleOrTooManyFixups)
}

// 3. Purgeable Volatile Token Queues (`osfmk/vm/vm_purgeable_internal.h`)
pub const PURGEABLE_Q_TYPE_OBSOLETE: u32 = 0;
pub const PURGEABLE_Q_TYPE_FIFO: u32 = 1;
pub const PURGEABLE_Q_TYPE_LIFO: u32 = 2;
pub const PURGEABLE_Q_TYPE_MAX: u32 = 3;
pub const NUM_VOLATILE_GROUPS: usize = 8;

#[derive(Debug, Clone)]
pub struct VmPurgeableQueueManager {
    q_type: u32,
    groups: [VecDeque<u64>; NUM_VOLATILE_GROUPS],
    tokens: usize,
}

impl VmPurgeableQueueManager {
    pub fn new(q_type: u32) -> Self {
        Self {
            q_type,
            groups: core::array::from_fn(|_| VecDeque::new()),
            tokens: 0,
        }
    }

    pub const fn q_type(&self) -> u32 { self.q_type }
    pub const fn token_count(&self) -> usize { self.tokens }

    pub fn add_volatile(&mut self, group: usize, object_id: u64) -> bool {
        if group >= NUM_VOLATILE_GROUPS {
            return false;
        }
        self.groups[group].push_back(object_id);
        self.tokens = self.tokens.saturating_add(1);
        true
    }

    /// Purges one volatile object from the lowest non-empty group respecting FIFO/LIFO order.
    pub fn purge_next(&mut self) -> Option<(usize, u64)> {
        for (g, q) in self.groups.iter_mut().enumerate() {
            if q.is_empty() {
                continue;
            }
            let obj = match self.q_type {
                PURGEABLE_Q_TYPE_LIFO => q.pop_back(),
                _ => q.pop_front(),
            };
            if let Some(id) = obj {
                self.tokens = self.tokens.saturating_sub(1);
                return Some((g, id));
            }
        }
        None
    }

    pub fn group_len(&self, group: usize) -> usize {
        self.groups.get(group).map(|q| q.len()).unwrap_or(0)
    }
}

// 4. VM Sanitize Telemetry (`osfmk/vm/vm_sanitize_telemetry.h`)
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmSanitizeMethod {
    MachMakeMemoryEntry = 1,
    MachMemoryEntryPageOp = 2,
    MachMemoryEntryRangeOp = 3,
    MachMemoryEntryMapSize = 4,
    MachMemoryObjectMemoryEntry = 5,
    VmAllocateFixed = 6,
    VmAllocateAnywhere = 7,
    VmDeallocate = 8,
    Munmap = 9,
    VmMapRemap = 10,
    Mmap = 11,
    MapWithLinkingNp = 12,
    EnterMemObj = 13,
    EnterMemObjCtl = 14,
    MremapEncrypted = 15,
    VmWireUser = 16,
    VmUnwireUser = 17,
    VmMapWire = 18,
    VmMapUnwire = 19,
    Vslock = 20,
    Vsunlock = 21,
    VmMapCopyOverwrite = 22,
    VmMapCopyin = 23,
    VmMapReadUser = 24,
    VmMapWriteUser = 25,
    MachVmInherit = 26,
    VmInherit = 27,
    Vm32Inherit = 28,
    VmMapInherit = 29,
    Minherit = 30,
    MachVmProtect = 31,
    VmProtect = 32,
    Vm32Protect = 33,
    VmMapProtect = 34,
    Mprotect = 35,
    Useracc = 36,
    VmMapMsync = 37,
    Msync = 38,
    VmMapMachineAttribute = 39,
    Mincore = 40,
    VmMapPageRangeInfo = 41,
    VmMapPageRangeQuery = 42,
    VmBehaviorSet = 43,
    Madvise = 44,
    MachVmDeferredReclamationBufferInit = 45,
    MachVmRangeCreate = 46,
    SharedRegionMapAndSlide2Np = 47,
    Test = 48,
    VmMapReallocate = 49,
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmSanitizeChecker {
    AddrSize = 1,
    ProtCurMax = 2,
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmSanitizeCheckerCount {
    Count1 = 1,
    Count2 = 2,
    Count3 = 3,
    Count4 = 4,
    Count5 = 5,
}
