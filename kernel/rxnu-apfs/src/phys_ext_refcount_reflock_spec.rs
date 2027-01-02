#![forbid(unsafe_code)]

//! Wave 39 Track 5 (Phase 273): Apple APFS Physical-Extent Refcount Tree (`j_phys_ext_key_t` /
//! `j_phys_ext_val_t` CoW clone accounting) and XNU `osfmk/kern/kern_apfs_reflock.h`
//! `KERN_APFS_REFLOCK_*` state machine.
//!
//! Note on `APFS_KIND_*`: re-exports the Apple File System Reference values from `crate::consts`
//! (`APFS_KIND_ANY = 0`, `APFS_KIND_NEW = 1`, `APFS_KIND_UPDATE = 2`, `APFS_KIND_DEAD = 3`,
//! `APFS_KIND_UPDATE_REFCNT = 4`), reconciling cleanly with the existing crate.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub use crate::consts::{
    APFS_KIND_ANY, APFS_KIND_DEAD, APFS_KIND_NEW, APFS_KIND_UPDATE, APFS_KIND_UPDATE_REFCNT,
    APFS_TYPE_EXTENT, OBJ_ID_MASK, OBJ_TYPE_SHIFT, PEXT_KIND_MASK, PEXT_KIND_SHIFT, PEXT_LEN_MASK,
};

pub const J_PHYS_EXT_KEY_WIRE_SIZE: usize = 8;
pub const J_PHYS_EXT_VAL_WIRE_SIZE: usize = 20;

// XNU `osfmk/kern/kern_apfs_reflock.h` constants
pub const KERN_APFS_REFLOCK_WAITERS_BIT: u32 = 16;
pub const KERN_APFS_REFLOCK_DESTROYED: u64 = u64::MAX;
pub const KERN_APFS_SLEEP_DEBOUNCE_MASK: u64 = 0x0000_00F0_000F_FFFF;

pub const KERN_APFS_REFLOCK_IN_DEFAULT: u32 = 0x0;
pub const KERN_APFS_REFLOCK_IN_LOCK_IF_LAST: u32 = 0x1;
pub const KERN_APFS_REFLOCK_IN_LOCK_IF_FIRST: u32 = 0x2;
pub const KERN_APFS_REFLOCK_IN_WILL_WAIT: u32 = 0x4;
pub const KERN_APFS_REFLOCK_IN_FORCE: u32 = 0x8;
pub const KERN_APFS_REFLOCK_IN_ALLOW_FORCE: u32 = 0x10;

pub const KERN_APFS_REFLOCK_OUT_DEFAULT: u32 = 0x0;
pub const KERN_APFS_REFLOCK_OUT_LOCKED: u32 = 0x1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysExtReflockError {
    BufferTooShort,
    InvalidRecordType { expected: u8, got: u8 },
    LengthOutOfRange(u64),
    InvalidKind(u8),
    ZeroLengthExtent,
    RangeOverflow,
    OverlappingExtent { start: u64, len: u64 },
    UnallocatedRange { start: u64, len: u64 },
    RefcountOverflow,
    InvalidReflockFlags,
    ReflockDestroyed,
    ReflockNotOwner,
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, PhysExtReflockError> {
    let b = buf.get(off..off + 4).ok_or(PhysExtReflockError::BufferTooShort)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, PhysExtReflockError> {
    let b = buf.get(off..off + 8).ok_or(PhysExtReflockError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// APFS `j_phys_ext_key_t` (`8` bytes LE): 60-bit physical start block + 4-bit `APFS_TYPE_EXTENT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JPhysExtKeyWire {
    pub paddr: u64,
}

impl JPhysExtKeyWire {
    pub fn encode_le(&self) -> Result<[u8; J_PHYS_EXT_KEY_WIRE_SIZE], PhysExtReflockError> {
        if self.paddr > OBJ_ID_MASK {
            return Err(PhysExtReflockError::RangeOverflow);
        }
        let raw = (self.paddr & OBJ_ID_MASK) | ((APFS_TYPE_EXTENT as u64) << OBJ_TYPE_SHIFT);
        Ok(raw.to_le_bytes())
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, PhysExtReflockError> {
        let raw = read_u64_le(buf, 0)?;
        let ty = (raw >> OBJ_TYPE_SHIFT) as u8;
        if ty != APFS_TYPE_EXTENT {
            return Err(PhysExtReflockError::InvalidRecordType {
                expected: APFS_TYPE_EXTENT,
                got: ty,
            });
        }
        Ok(Self {
            paddr: raw & OBJ_ID_MASK,
        })
    }
}

/// APFS `j_phys_ext_val_t` (`20` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JPhysExtValWire {
    pub length_blocks: u64,
    pub kind: u8,
    pub owning_obj_id: u64,
    pub refcnt: i32,
}

impl JPhysExtValWire {
    pub fn encode_le(&self) -> Result<[u8; J_PHYS_EXT_VAL_WIRE_SIZE], PhysExtReflockError> {
        if self.length_blocks > PEXT_LEN_MASK {
            return Err(PhysExtReflockError::LengthOutOfRange(self.length_blocks));
        }
        if (self.kind as u64) > (PEXT_KIND_MASK >> PEXT_KIND_SHIFT) {
            return Err(PhysExtReflockError::InvalidKind(self.kind));
        }
        let len_and_kind = (self.length_blocks & PEXT_LEN_MASK) | ((self.kind as u64) << PEXT_KIND_SHIFT);
        let mut out = [0u8; J_PHYS_EXT_VAL_WIRE_SIZE];
        out[0..8].copy_from_slice(&len_and_kind.to_le_bytes());
        out[8..16].copy_from_slice(&self.owning_obj_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.refcnt.to_le_bytes());
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, PhysExtReflockError> {
        if buf.len() < J_PHYS_EXT_VAL_WIRE_SIZE {
            return Err(PhysExtReflockError::BufferTooShort);
        }
        let len_and_kind = read_u64_le(buf, 0)?;
        let length_blocks = len_and_kind & PEXT_LEN_MASK;
        let kind = ((len_and_kind & PEXT_KIND_MASK) >> PEXT_KIND_SHIFT) as u8;
        let owning_obj_id = read_u64_le(buf, 8)?;
        let refcnt = read_u32_le(buf, 16)? as i32;
        Ok(Self {
            length_blocks,
            kind,
            owning_obj_id,
            refcnt,
        })
    }
}

/// Non-overlapping CoW clone physical-extent refcount table keyed by `start_paddr`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PhysExtRefcountTable {
    entries: BTreeMap<u64, JPhysExtValWire>,
}

impl PhysExtRefcountTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, start_paddr: u64) -> Option<&JPhysExtValWire> {
        self.entries.get(&start_paddr)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &JPhysExtValWire)> {
        self.entries.iter()
    }

    /// Allocates a new non-overlapping physical extent with `refcnt = 1`.
    pub fn alloc_extent(
        &mut self,
        start_paddr: u64,
        length_blocks: u64,
        owning_obj_id: u64,
    ) -> Result<(), PhysExtReflockError> {
        if length_blocks == 0 {
            return Err(PhysExtReflockError::ZeroLengthExtent);
        }
        let end = start_paddr
            .checked_add(length_blocks)
            .ok_or(PhysExtReflockError::RangeOverflow)?;
        if length_blocks > PEXT_LEN_MASK {
            return Err(PhysExtReflockError::LengthOutOfRange(length_blocks));
        }

        // Check overlap with predecessor and any successor before `end`.
        if let Some((&prev_start, prev_val)) = self.entries.range(..start_paddr).next_back() {
            let prev_end = prev_start.saturating_add(prev_val.length_blocks);
            if prev_end > start_paddr {
                return Err(PhysExtReflockError::OverlappingExtent {
                    start: start_paddr,
                    len: length_blocks,
                });
            }
        }
        if let Some((&next_start, _)) = self.entries.range(start_paddr..end).next() {
            let _ = next_start;
            return Err(PhysExtReflockError::OverlappingExtent {
                start: start_paddr,
                len: length_blocks,
            });
        }

        self.entries.insert(
            start_paddr,
            JPhysExtValWire {
                length_blocks,
                kind: APFS_KIND_NEW as u8,
                owning_obj_id,
                refcnt: 1,
            },
        );
        Ok(())
    }

    /// Splits extents cleanly at boundary `split_at` if strictly inside an existing extent.
    fn split_at(&mut self, split_at: u64) {
        let Some((&start, &val)) = self.entries.range(..split_at).next_back() else {
            return;
        };
        let end = start.saturating_add(val.length_blocks);
        if split_at > start && split_at < end {
            let left_len = split_at - start;
            let right_len = end - split_at;
            self.entries.insert(
                start,
                JPhysExtValWire {
                    length_blocks: left_len,
                    ..val
                },
            );
            self.entries.insert(
                split_at,
                JPhysExtValWire {
                    length_blocks: right_len,
                    ..val
                },
            );
        }
    }

    /// Verifies that `[range_start, range_start + range_len)` is fully covered by allocated extents.
    fn ensure_fully_covered(&self, range_start: u64, range_len: u64) -> Result<u64, PhysExtReflockError> {
        if range_len == 0 {
            return Err(PhysExtReflockError::ZeroLengthExtent);
        }
        let end = range_start
            .checked_add(range_len)
            .ok_or(PhysExtReflockError::RangeOverflow)?;
        let mut cursor = range_start;
        for (&s, v) in self.entries.range(range_start..end) {
            if s != cursor {
                return Err(PhysExtReflockError::UnallocatedRange {
                    start: range_start,
                    len: range_len,
                });
            }
            cursor = s
                .checked_add(v.length_blocks)
                .ok_or(PhysExtReflockError::RangeOverflow)?;
        }
        if cursor != end {
            return Err(PhysExtReflockError::UnallocatedRange {
                start: range_start,
                len: range_len,
            });
        }
        Ok(end)
    }

    /// Retains a cloned reference over `[range_start, range_start + range_len)`, splitting partial extents.
    pub fn clone_retain_range(
        &mut self,
        range_start: u64,
        range_len: u64,
    ) -> Result<(), PhysExtReflockError> {
        if range_len == 0 {
            return Err(PhysExtReflockError::ZeroLengthExtent);
        }
        let end = range_start
            .checked_add(range_len)
            .ok_or(PhysExtReflockError::RangeOverflow)?;
        self.split_at(range_start);
        self.split_at(end);
        self.ensure_fully_covered(range_start, range_len)?;

        let keys: Vec<u64> = self.entries.range(range_start..end).map(|(&k, _)| k).collect();
        for k in &keys {
            let v = self.entries.get(k).unwrap();
            if v.refcnt.checked_add(1).is_none() {
                return Err(PhysExtReflockError::RefcountOverflow);
            }
        }
        for k in keys {
            let v = self.entries.get_mut(&k).unwrap();
            v.refcnt += 1;
            v.kind = APFS_KIND_UPDATE_REFCNT as u8;
        }
        Ok(())
    }

    /// Releases a reference over `[range_start, range_start + range_len)`, returning freed `(start, len)` ranges.
    pub fn release_range(
        &mut self,
        range_start: u64,
        range_len: u64,
    ) -> Result<Vec<(u64, u64)>, PhysExtReflockError> {
        if range_len == 0 {
            return Err(PhysExtReflockError::ZeroLengthExtent);
        }
        let end = range_start
            .checked_add(range_len)
            .ok_or(PhysExtReflockError::RangeOverflow)?;
        self.split_at(range_start);
        self.split_at(end);
        self.ensure_fully_covered(range_start, range_len)?;

        let keys: Vec<u64> = self.entries.range(range_start..end).map(|(&k, _)| k).collect();
        let mut freed = Vec::new();
        for k in keys {
            let entry = self.entries.get_mut(&k).unwrap();
            entry.refcnt -= 1;
            if entry.refcnt <= 0 {
                let len = entry.length_blocks;
                self.entries.remove(&k);
                freed.push((k, len));
            } else {
                entry.kind = APFS_KIND_UPDATE_REFCNT as u8;
            }
        }
        Ok(freed)
    }
}

/// Safe single-state-machine model of XNU `kern_apfs_reflock_t` (`osfmk/kern/kern_apfs_reflock.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernApfsReflock {
    owner: Option<u32>,
    waiters: u16,
    allow_force: bool,
    destroyed: bool,
    count: u64,
}

impl Default for KernApfsReflock {
    fn default() -> Self {
        Self::new()
    }
}

impl KernApfsReflock {
    pub const fn new() -> Self {
        Self {
            owner: None,
            waiters: 0,
            allow_force: false,
            destroyed: false,
            count: 0,
        }
    }

    pub const fn refcount(&self) -> u64 {
        self.count
    }

    pub const fn is_locked(&self) -> bool {
        self.owner.is_some()
    }

    pub const fn allow_force(&self) -> bool {
        self.allow_force
    }

    pub const fn waiters(&self) -> u16 {
        self.waiters
    }

    pub fn destroy(&mut self) {
        self.destroyed = true;
        self.owner = None;
        self.allow_force = false;
    }

    pub fn try_get_ref(
        &mut self,
        caller_tid: u32,
        in_flags: u32,
    ) -> Result<(bool, u32), PhysExtReflockError> {
        if self.destroyed {
            return Err(PhysExtReflockError::ReflockDestroyed);
        }
        let force = (in_flags & KERN_APFS_REFLOCK_IN_FORCE) != 0;
        let lock_if_first = (in_flags & KERN_APFS_REFLOCK_IN_LOCK_IF_FIRST) != 0;
        let will_wait = (in_flags & KERN_APFS_REFLOCK_IN_WILL_WAIT) != 0;
        if force && lock_if_first {
            return Err(PhysExtReflockError::InvalidReflockFlags);
        }
        if self.owner.is_some() && !(force && self.allow_force) {
            if will_wait {
                self.waiters = self.waiters.saturating_add(1);
            }
            return Ok((false, KERN_APFS_REFLOCK_OUT_DEFAULT));
        }
        let prev = self.count;
        self.count = self.count.checked_add(1).ok_or(PhysExtReflockError::RefcountOverflow)?;
        if lock_if_first && prev == 0 {
            self.owner = Some(caller_tid);
            self.allow_force = false;
            return Ok((true, KERN_APFS_REFLOCK_OUT_LOCKED));
        }
        Ok((true, KERN_APFS_REFLOCK_OUT_DEFAULT))
    }

    pub fn try_put_ref(
        &mut self,
        caller_tid: u32,
        in_flags: u32,
    ) -> Result<(bool, u32), PhysExtReflockError> {
        if self.destroyed {
            return Err(PhysExtReflockError::ReflockDestroyed);
        }
        let force = (in_flags & KERN_APFS_REFLOCK_IN_FORCE) != 0;
        let lock_if_last = (in_flags & KERN_APFS_REFLOCK_IN_LOCK_IF_LAST) != 0;
        let will_wait = (in_flags & KERN_APFS_REFLOCK_IN_WILL_WAIT) != 0;
        if force && lock_if_last {
            return Err(PhysExtReflockError::InvalidReflockFlags);
        }
        if self.owner.is_some() && !(force && self.allow_force) {
            if will_wait {
                self.waiters = self.waiters.saturating_add(1);
            }
            return Ok((false, KERN_APFS_REFLOCK_OUT_DEFAULT));
        }
        if self.count == 0 {
            return Ok((false, KERN_APFS_REFLOCK_OUT_DEFAULT));
        }
        self.count -= 1;
        if lock_if_last && self.count == 0 {
            self.owner = Some(caller_tid);
            self.allow_force = false;
            return Ok((true, KERN_APFS_REFLOCK_OUT_LOCKED));
        }
        Ok((true, KERN_APFS_REFLOCK_OUT_DEFAULT))
    }

    pub fn try_lock(&mut self, caller_tid: u32, in_flags: u32) -> Result<Option<u64>, PhysExtReflockError> {
        if self.destroyed {
            return Err(PhysExtReflockError::ReflockDestroyed);
        }
        if self.owner.is_some() {
            if (in_flags & KERN_APFS_REFLOCK_IN_WILL_WAIT) != 0 {
                self.waiters = self.waiters.saturating_add(1);
            }
            return Ok(None);
        }
        self.owner = Some(caller_tid);
        self.allow_force = (in_flags & KERN_APFS_REFLOCK_IN_ALLOW_FORCE) != 0;
        Ok(Some(self.count))
    }

    pub fn unlock(&mut self, caller_tid: u32) -> Result<(), PhysExtReflockError> {
        if self.destroyed {
            return Err(PhysExtReflockError::ReflockDestroyed);
        }
        if self.owner != Some(caller_tid) {
            return Err(PhysExtReflockError::ReflockNotOwner);
        }
        self.owner = None;
        self.allow_force = false;
        self.waiters = 0;
        Ok(())
    }
}
