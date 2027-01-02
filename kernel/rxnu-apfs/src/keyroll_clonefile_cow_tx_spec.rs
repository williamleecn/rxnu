#![forbid(unsafe_code)]

//! Wave 44 Track 5 (Phase 323): Apple APFS Live Per-Extent Encryption Key-Rolling
//! (`crypto_id` dual-epoch migration cursor across interrupted checkpoint restarts) and
//! Atomic `clonefileat` CoW File/Directory-Tree Transaction Simulator (`j_phys_ext_val_t`
//! refcount accounting, shared extent splitting on partial overwrite, and block reclaim).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub use crate::consts::{
    APFS_KIND_DEAD, APFS_KIND_NEW, APFS_KIND_UPDATE, APFS_KIND_UPDATE_REFCNT, INODE_WAS_CLONED,
    INODE_WAS_EVER_CLONED, PEXT_KIND_MASK, PEXT_KIND_SHIFT, PEXT_LEN_MASK, PROTECTION_CLASS_A,
    PROTECTION_CLASS_B, PROTECTION_CLASS_C, PROTECTION_CLASS_D, PROTECTION_CLASS_DIR_NONE,
    PROTECTION_CLASS_F, PROTECTION_CLASS_M,
};

pub const KEYROLL_CURSOR_WIRE_SIZE: usize = 49;
pub const J_PHYS_EXT_VAL_SIZE: usize = 20;
pub const WRAPPED_VEK_MAX_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRollCloneError {
    BufferTooShort,
    InvalidPhase(u8),
    InvalidProtectionClass(u32),
    InvalidKeyEpoch,
    KeyAlreadyRolling,
    NoActiveRoll,
    NoCheckpointToResume,
    KeyNotFound { crypto_id: u64 },
    NodeNotFound { oid: u64 },
    ParentNotDirectory { oid: u64 },
    AlreadyExists,
    DirectoryNotEmpty { oid: u64 },
    ZeroLengthRange,
    RangeOutOfBounds,
    RangeOverflow,
    RefcountOverflow,
    ExtentMissing { paddr: u64 },
    NoActiveTransaction,
    TransactionAlreadyActive,
    InvalidKind(u8),
    LengthOutOfRange(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyRollPhase {
    Idle = 0,
    InProgress = 1,
    PausedCheckpoint = 2,
    Completed = 3,
    Aborted = 4,
}

impl KeyRollPhase {
    fn from_u8(v: u8) -> Result<Self, KeyRollCloneError> {
        match v {
            0 => Ok(Self::Idle),
            1 => Ok(Self::InProgress),
            2 => Ok(Self::PausedCheckpoint),
            3 => Ok(Self::Completed),
            4 => Ok(Self::Aborted),
            other => Err(KeyRollCloneError::InvalidPhase(other)),
        }
    }
}

pub fn is_valid_cp_class(cp_class: u32) -> bool {
    matches!(
        cp_class,
        PROTECTION_CLASS_DIR_NONE
            | PROTECTION_CLASS_A
            | PROTECTION_CLASS_B
            | PROTECTION_CLASS_C
            | PROTECTION_CLASS_D
            | PROTECTION_CLASS_F
            | PROTECTION_CLASS_M
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedFileKey {
    pub crypto_id: u64,
    pub epoch: u32,
    pub cp_class: u32,
    pub wrapped_vek: Vec<u8>,
}

impl WrappedFileKey {
    pub fn new(crypto_id: u64, epoch: u32, cp_class: u32, wrapped_vek: Vec<u8>) -> Result<Self, KeyRollCloneError> {
        if !is_valid_cp_class(cp_class) {
            return Err(KeyRollCloneError::InvalidProtectionClass(cp_class));
        }
        if wrapped_vek.is_empty() || wrapped_vek.len() > WRAPPED_VEK_MAX_LEN {
            return Err(KeyRollCloneError::InvalidKeyEpoch);
        }
        Ok(Self { crypto_id, epoch, cp_class, wrapped_vek })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualEpochKeyState {
    pub old_key: WrappedFileKey,
    pub new_key: WrappedFileKey,
}

/// Persistent dual-epoch key-rolling migration cursor stored across checkpoint restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRollCursor {
    pub volume_xid: u64,
    pub next_file_oid: u64,
    pub next_logical_block: u64,
    pub rolled_extents: u64,
    pub total_extents: u64,
    pub rolled_blocks: u64,
    pub phase: KeyRollPhase,
}

impl KeyRollCursor {
    pub fn encode_le(&self) -> [u8; KEYROLL_CURSOR_WIRE_SIZE] {
        let mut out = [0u8; KEYROLL_CURSOR_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.volume_xid.to_le_bytes());
        out[8..16].copy_from_slice(&self.next_file_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.next_logical_block.to_le_bytes());
        out[24..32].copy_from_slice(&self.rolled_extents.to_le_bytes());
        out[32..40].copy_from_slice(&self.total_extents.to_le_bytes());
        out[40..48].copy_from_slice(&self.rolled_blocks.to_le_bytes());
        out[48] = self.phase as u8;
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, KeyRollCloneError> {
        if buf.len() < KEYROLL_CURSOR_WIRE_SIZE {
            return Err(KeyRollCloneError::BufferTooShort);
        }
        let u64_at = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        Ok(Self {
            volume_xid: u64_at(0),
            next_file_oid: u64_at(8),
            next_logical_block: u64_at(16),
            rolled_extents: u64_at(24),
            total_extents: u64_at(32),
            rolled_blocks: u64_at(40),
            phase: KeyRollPhase::from_u8(buf[48])?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentRollRecord {
    pub file_oid: u64,
    pub logical_block: u64,
    pub length_blocks: u64,
    pub crypto_id: u64,
    pub key_epoch: u32,
}

/// Dual-epoch live per-extent encryption key-rolling engine.
#[derive(Debug, Clone)]
pub struct KeyRollEngine {
    pub keys: BTreeMap<u64, DualEpochKeyState>,
    pub extents: Vec<ExtentRollRecord>,
    pub cursor: KeyRollCursor,
    saved_checkpoint: Option<KeyRollCursor>,
}

impl KeyRollEngine {
    pub fn new(volume_xid: u64) -> Self {
        Self {
            keys: BTreeMap::new(),
            extents: Vec::new(),
            cursor: KeyRollCursor {
                volume_xid, next_file_oid: 0, next_logical_block: 0,
                rolled_extents: 0, total_extents: 0, rolled_blocks: 0, phase: KeyRollPhase::Idle,
            },
            saved_checkpoint: None,
        }
    }

    pub fn register_dual_key(&mut self, old_key: WrappedFileKey, new_key: WrappedFileKey) -> Result<(), KeyRollCloneError> {
        if old_key.crypto_id != new_key.crypto_id || new_key.epoch <= old_key.epoch {
            return Err(KeyRollCloneError::InvalidKeyEpoch);
        }
        self.keys.insert(old_key.crypto_id, DualEpochKeyState { old_key, new_key });
        Ok(())
    }

    pub fn register_extent(&mut self, file_oid: u64, logical_block: u64, length_blocks: u64, crypto_id: u64) -> Result<(), KeyRollCloneError> {
        if length_blocks == 0 {
            return Err(KeyRollCloneError::ZeroLengthRange);
        }
        let pair = self.keys.get(&crypto_id).ok_or(KeyRollCloneError::KeyNotFound { crypto_id })?;
        self.extents.push(ExtentRollRecord { file_oid, logical_block, length_blocks, crypto_id, key_epoch: pair.old_key.epoch });
        self.extents.sort_by_key(|e| (e.file_oid, e.logical_block));
        Ok(())
    }

    pub fn start_roll(&mut self) -> Result<(), KeyRollCloneError> {
        if matches!(self.cursor.phase, KeyRollPhase::InProgress | KeyRollPhase::PausedCheckpoint) {
            return Err(KeyRollCloneError::KeyAlreadyRolling);
        }
        self.cursor.total_extents = self.extents.len() as u64;
        self.cursor.rolled_extents = 0;
        self.cursor.rolled_blocks = 0;
        if let Some(first) = self.extents.first() {
            self.cursor.next_file_oid = first.file_oid;
            self.cursor.next_logical_block = first.logical_block;
            self.cursor.phase = KeyRollPhase::InProgress;
        } else {
            self.cursor.phase = KeyRollPhase::Completed;
        }
        Ok(())
    }

    /// Re-encrypts up to `max_extents` pending extents into the new `crypto_id` epoch.
    pub fn advance_batch(&mut self, max_extents: usize) -> Result<usize, KeyRollCloneError> {
        if self.cursor.phase != KeyRollPhase::InProgress {
            return Err(KeyRollCloneError::NoActiveRoll);
        }
        let mut rolled = 0usize;
        for ext in self.extents.iter_mut() {
            if rolled >= max_extents { break; }
            if (ext.file_oid, ext.logical_block) < (self.cursor.next_file_oid, self.cursor.next_logical_block) {
                continue;
            }
            let pair = self.keys.get(&ext.crypto_id).ok_or(KeyRollCloneError::KeyNotFound { crypto_id: ext.crypto_id })?;
            ext.key_epoch = pair.new_key.epoch;
            self.cursor.rolled_extents = self.cursor.rolled_extents.saturating_add(1);
            self.cursor.rolled_blocks = self.cursor.rolled_blocks.saturating_add(ext.length_blocks);
            self.cursor.volume_xid = self.cursor.volume_xid.saturating_add(1);
            rolled += 1;
        }
        if let Some(next) = self.extents.iter().find(|e| self.keys.get(&e.crypto_id).map(|p| e.key_epoch == p.old_key.epoch).unwrap_or(false)) {
            self.cursor.next_file_oid = next.file_oid;
            self.cursor.next_logical_block = next.logical_block;
        } else {
            self.cursor.phase = KeyRollPhase::Completed;
            self.saved_checkpoint = None;
        }
        Ok(rolled)
    }

    /// Simulates an interrupted checkpoint; persists wire cursor bytes for recovery.
    pub fn pause_for_checkpoint(&mut self) -> Result<[u8; KEYROLL_CURSOR_WIRE_SIZE], KeyRollCloneError> {
        if self.cursor.phase != KeyRollPhase::InProgress {
            return Err(KeyRollCloneError::NoActiveRoll);
        }
        self.cursor.phase = KeyRollPhase::PausedCheckpoint;
        self.saved_checkpoint = Some(self.cursor);
        Ok(self.cursor.encode_le())
    }

    /// Resumes an interrupted key-roll from a decoded checkpoint cursor.
    pub fn resume_from_checkpoint_wire(&mut self, wire: &[u8]) -> Result<(), KeyRollCloneError> {
        let mut decoded = KeyRollCursor::decode_le(wire)?;
        if decoded.phase != KeyRollPhase::PausedCheckpoint {
            return Err(KeyRollCloneError::NoCheckpointToResume);
        }
        decoded.phase = KeyRollPhase::InProgress;
        self.cursor = decoded;
        Ok(())
    }

    /// Aborts migration and reverts rolled extents back to the old key epoch.
    pub fn abort_and_rollback(&mut self) -> Result<(), KeyRollCloneError> {
        if !matches!(self.cursor.phase, KeyRollPhase::InProgress | KeyRollPhase::PausedCheckpoint) {
            return Err(KeyRollCloneError::NoActiveRoll);
        }
        for ext in self.extents.iter_mut() {
            if let Some(pair) = self.keys.get(&ext.crypto_id) {
                ext.key_epoch = pair.old_key.epoch;
            }
        }
        self.cursor.phase = KeyRollPhase::Aborted;
        self.cursor.rolled_extents = 0;
        self.cursor.rolled_blocks = 0;
        self.saved_checkpoint = None;
        Ok(())
    }

    /// Selects the active wrapped file key for a specific `(file_oid, logical_block)`.
    pub fn resolve_key_for_extent(&self, file_oid: u64, logical_block: u64) -> Result<&WrappedFileKey, KeyRollCloneError> {
        let ext = self.extents.iter()
            .find(|e| e.file_oid == file_oid && logical_block >= e.logical_block && logical_block < e.logical_block.saturating_add(e.length_blocks))
            .ok_or(KeyRollCloneError::RangeOutOfBounds)?;
        let pair = self.keys.get(&ext.crypto_id).ok_or(KeyRollCloneError::KeyNotFound { crypto_id: ext.crypto_id })?;
        Ok(if ext.key_epoch == pair.new_key.epoch { &pair.new_key } else { &pair.old_key })
    }
}

/// APFS `j_phys_ext_val_t` wire encoder/decoder (`20` bytes LE).
pub fn encode_phys_ext_ref_le(length_blocks: u64, kind: u8, owning_obj_id: u64, refcnt: i32) -> Result<[u8; J_PHYS_EXT_VAL_SIZE], KeyRollCloneError> {
    if length_blocks > PEXT_LEN_MASK {
        return Err(KeyRollCloneError::LengthOutOfRange(length_blocks));
    }
    if (kind as u64) > (PEXT_KIND_MASK >> PEXT_KIND_SHIFT) {
        return Err(KeyRollCloneError::InvalidKind(kind));
    }
    let len_and_kind = (length_blocks & PEXT_LEN_MASK) | ((kind as u64) << PEXT_KIND_SHIFT);
    let mut out = [0u8; J_PHYS_EXT_VAL_SIZE];
    out[0..8].copy_from_slice(&len_and_kind.to_le_bytes());
    out[8..16].copy_from_slice(&owning_obj_id.to_le_bytes());
    out[16..20].copy_from_slice(&refcnt.to_le_bytes());
    Ok(out)
}

pub fn decode_phys_ext_ref_le(buf: &[u8]) -> Result<(u64, u8, u64, i32), KeyRollCloneError> {
    if buf.len() < J_PHYS_EXT_VAL_SIZE {
        return Err(KeyRollCloneError::BufferTooShort);
    }
    let len_and_kind = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let owning_obj_id = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let refcnt = i32::from_le_bytes(buf[16..20].try_into().unwrap());
    Ok((len_and_kind & PEXT_LEN_MASK, ((len_and_kind & PEXT_KIND_MASK) >> PEXT_KIND_SHIFT) as u8, owning_obj_id, refcnt))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowFileExtent { pub logical_block: u64, pub length_blocks: u64, pub phys_start_block: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysExtentRefEntry { pub length_blocks: u64, pub owning_obj_id: u64, pub refcnt: i32, pub kind: u8 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowNodeKind { RegularFile, Directory }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowInode {
    pub oid: u64, pub parent_oid: u64, pub name: String, pub kind: CowNodeKind,
    pub internal_flags: u64, pub size_blocks: u64, pub extents: Vec<CowFileExtent>, pub children: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
struct CowTxSnapshot {
    next_oid: u64, next_phys_block: u64, freed_blocks: Vec<u64>,
    inodes: BTreeMap<u64, CowInode>, phys_refs: BTreeMap<u64, PhysExtentRefEntry>,
}

/// Atomic `clonefileat` CoW File/Directory-Tree Transaction Simulator.
#[derive(Debug, Clone)]
pub struct ClonefileCowTxEngine {
    pub next_oid: u64, pub next_phys_block: u64, pub freed_blocks: Vec<u64>,
    pub inodes: BTreeMap<u64, CowInode>, pub phys_refs: BTreeMap<u64, PhysExtentRefEntry>,
    active_tx: Option<CowTxSnapshot>,
}

impl ClonefileCowTxEngine {
    pub fn new(root_oid: u64, first_data_block: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(root_oid, CowInode {
            oid: root_oid, parent_oid: 1, name: String::from("/"), kind: CowNodeKind::Directory,
            internal_flags: 0, size_blocks: 0, extents: Vec::new(), children: BTreeMap::new(),
        });
        Self { next_oid: root_oid + 1, next_phys_block: first_data_block, freed_blocks: Vec::new(), inodes, phys_refs: BTreeMap::new(), active_tx: None }
    }

    pub fn tx_begin(&mut self) -> Result<(), KeyRollCloneError> {
        if self.active_tx.is_some() { return Err(KeyRollCloneError::TransactionAlreadyActive); }
        self.active_tx = Some(CowTxSnapshot {
            next_oid: self.next_oid, next_phys_block: self.next_phys_block, freed_blocks: self.freed_blocks.clone(),
            inodes: self.inodes.clone(), phys_refs: self.phys_refs.clone(),
        });
        Ok(())
    }

    pub fn tx_commit(&mut self) -> Result<(), KeyRollCloneError> {
        self.active_tx.take().map(|_| ()).ok_or(KeyRollCloneError::NoActiveTransaction)
    }

    pub fn tx_rollback(&mut self) -> Result<(), KeyRollCloneError> {
        let s = self.active_tx.take().ok_or(KeyRollCloneError::NoActiveTransaction)?;
        self.next_oid = s.next_oid; self.next_phys_block = s.next_phys_block;
        self.freed_blocks = s.freed_blocks; self.inodes = s.inodes; self.phys_refs = s.phys_refs;
        Ok(())
    }

    fn alloc_blocks(&mut self, len: u64) -> u64 { let s = self.next_phys_block; self.next_phys_block = self.next_phys_block.saturating_add(len); s }

    fn inc_ref(&mut self, paddr: u64) -> Result<(), KeyRollCloneError> {
        let e = self.phys_refs.get_mut(&paddr).ok_or(KeyRollCloneError::ExtentMissing { paddr })?;
        e.refcnt = e.refcnt.checked_add(1).ok_or(KeyRollCloneError::RefcountOverflow)?;
        e.kind = APFS_KIND_UPDATE_REFCNT as u8;
        Ok(())
    }

    fn dec_ref_and_reclaim(&mut self, paddr: u64) -> Result<bool, KeyRollCloneError> {
        let e = self.phys_refs.get_mut(&paddr).ok_or(KeyRollCloneError::ExtentMissing { paddr })?;
        e.refcnt -= 1;
        if e.refcnt <= 0 {
            let len = e.length_blocks;
            self.phys_refs.remove(&paddr);
            for b in 0..len { self.freed_blocks.push(paddr + b); }
            Ok(true)
        } else {
            e.kind = APFS_KIND_UPDATE_REFCNT as u8;
            Ok(false)
        }
    }

    fn check_parent_slot(&self, parent_oid: u64, name: &str) -> Result<(), KeyRollCloneError> {
        let p = self.inodes.get(&parent_oid).ok_or(KeyRollCloneError::NodeNotFound { oid: parent_oid })?;
        if p.kind != CowNodeKind::Directory { return Err(KeyRollCloneError::ParentNotDirectory { oid: parent_oid }); }
        if p.children.contains_key(name) { return Err(KeyRollCloneError::AlreadyExists); }
        Ok(())
    }

    pub fn create_dir(&mut self, parent_oid: u64, name: &str) -> Result<u64, KeyRollCloneError> {
        self.check_parent_slot(parent_oid, name)?;
        let oid = self.next_oid; self.next_oid += 1;
        self.inodes.insert(oid, CowInode {
            oid, parent_oid, name: String::from(name), kind: CowNodeKind::Directory,
            internal_flags: 0, size_blocks: 0, extents: Vec::new(), children: BTreeMap::new(),
        });
        self.inodes.get_mut(&parent_oid).unwrap().children.insert(String::from(name), oid);
        Ok(oid)
    }

    pub fn create_file_with_blocks(&mut self, parent_oid: u64, name: &str, length_blocks: u64) -> Result<u64, KeyRollCloneError> {
        if length_blocks == 0 { return Err(KeyRollCloneError::ZeroLengthRange); }
        self.check_parent_slot(parent_oid, name)?;
        let oid = self.next_oid; self.next_oid += 1;
        let phys_start = self.alloc_blocks(length_blocks);
        self.phys_refs.insert(phys_start, PhysExtentRefEntry { length_blocks, owning_obj_id: oid, refcnt: 1, kind: APFS_KIND_NEW as u8 });
        self.inodes.insert(oid, CowInode {
            oid, parent_oid, name: String::from(name), kind: CowNodeKind::RegularFile,
            internal_flags: 0, size_blocks: length_blocks,
            extents: vec![CowFileExtent { logical_block: 0, length_blocks, phys_start_block: phys_start }],
            children: BTreeMap::new(),
        });
        self.inodes.get_mut(&parent_oid).unwrap().children.insert(String::from(name), oid);
        Ok(oid)
    }

    /// Clones a file or entire directory tree via CoW refcount increments without copying blocks.
    pub fn clonefileat(&mut self, src_oid: u64, dst_parent_oid: u64, dst_name: &str) -> Result<u64, KeyRollCloneError> {
        self.check_parent_slot(dst_parent_oid, dst_name)?;
        let src = self.inodes.get(&src_oid).ok_or(KeyRollCloneError::NodeNotFound { oid: src_oid })?.clone();
        let dst_oid = self.next_oid; self.next_oid += 1;
        match src.kind {
            CowNodeKind::RegularFile => {
                for ext in &src.extents { self.inc_ref(ext.phys_start_block)?; }
                if let Some(s) = self.inodes.get_mut(&src_oid) { s.internal_flags |= INODE_WAS_EVER_CLONED; }
                self.inodes.insert(dst_oid, CowInode {
                    oid: dst_oid, parent_oid: dst_parent_oid, name: String::from(dst_name), kind: CowNodeKind::RegularFile,
                    internal_flags: INODE_WAS_CLONED | INODE_WAS_EVER_CLONED, size_blocks: src.size_blocks, extents: src.extents, children: BTreeMap::new(),
                });
            }
            CowNodeKind::Directory => {
                self.inodes.insert(dst_oid, CowInode {
                    oid: dst_oid, parent_oid: dst_parent_oid, name: String::from(dst_name), kind: CowNodeKind::Directory,
                    internal_flags: INODE_WAS_CLONED | INODE_WAS_EVER_CLONED, size_blocks: 0, extents: Vec::new(), children: BTreeMap::new(),
                });
                let entries: Vec<(String, u64)> = src.children.into_iter().collect();
                for (child_name, child_oid) in entries { self.clonefileat(child_oid, dst_oid, &child_name)?; }
            }
        }
        self.inodes.get_mut(&dst_parent_oid).unwrap().children.insert(String::from(dst_name), dst_oid);
        Ok(dst_oid)
    }

    /// CoW partial sub-range overwrite: splits shared extents crossing `[off, off+len)` across all referencing inodes.
    pub fn overwrite_subrange(&mut self, file_oid: u64, offset_blocks: u64, len_blocks: u64) -> Result<u64, KeyRollCloneError> {
        if len_blocks == 0 { return Err(KeyRollCloneError::ZeroLengthRange); }
        let ow_end = offset_blocks.checked_add(len_blocks).ok_or(KeyRollCloneError::RangeOverflow)?;
        let target_extents = self.inodes.get(&file_oid).ok_or(KeyRollCloneError::NodeNotFound { oid: file_oid })?.extents.clone();
        let new_phys_start = self.alloc_blocks(len_blocks);
        self.phys_refs.insert(new_phys_start, PhysExtentRefEntry { length_blocks: len_blocks, owning_obj_id: file_oid, refcnt: 1, kind: APFS_KIND_NEW as u8 });

        let mut updated = Vec::new();
        let mut split_points: Vec<(u64, u64, u64)> = Vec::new();
        for ext in target_extents {
            let (e_start, e_end) = (ext.logical_block, ext.logical_block + ext.length_blocks);
            if e_end <= offset_blocks || e_start >= ow_end { updated.push(ext); continue; }
            let (ov_start, ov_end) = (e_start.max(offset_blocks), e_end.min(ow_end));
            let (left_len, mid_len, right_len) = (ov_start - e_start, ov_end - ov_start, e_end - ov_end);
            let base_p = ext.phys_start_block;
            let orig_ref = *self.phys_refs.get(&base_p).ok_or(KeyRollCloneError::ExtentMissing { paddr: base_p })?;
            self.phys_refs.remove(&base_p);
            if left_len > 0 {
                self.phys_refs.insert(base_p, PhysExtentRefEntry { length_blocks: left_len, ..orig_ref });
                updated.push(CowFileExtent { logical_block: e_start, length_blocks: left_len, phys_start_block: base_p });
            }
            let mid_p = base_p + left_len;
            if orig_ref.refcnt > 1 {
                self.phys_refs.insert(mid_p, PhysExtentRefEntry { length_blocks: mid_len, owning_obj_id: orig_ref.owning_obj_id, refcnt: orig_ref.refcnt - 1, kind: APFS_KIND_UPDATE_REFCNT as u8 });
            } else {
                for b in 0..mid_len { self.freed_blocks.push(mid_p + b); }
            }
            if right_len > 0 {
                let right_p = mid_p + mid_len;
                self.phys_refs.insert(right_p, PhysExtentRefEntry { length_blocks: right_len, ..orig_ref });
                updated.push(CowFileExtent { logical_block: ov_end, length_blocks: right_len, phys_start_block: right_p });
            }
            if left_len > 0 || right_len > 0 { split_points.push((base_p, left_len, mid_len)); }
        }
        updated.push(CowFileExtent { logical_block: offset_blocks, length_blocks: len_blocks, phys_start_block: new_phys_start });
        updated.sort_by_key(|e| e.logical_block);
        self.inodes.get_mut(&file_oid).unwrap().extents = updated;

        for (base_p, left_len, mid_len) in split_points {
            for (oid, node) in self.inodes.iter_mut() {
                if *oid == file_oid { continue; }
                let mut new_exts = Vec::new();
                for e in node.extents.drain(..) {
                    if e.phys_start_block != base_p { new_exts.push(e); continue; }
                    let (mut cur_l, mut cur_p) = (e.logical_block, e.phys_start_block);
                    let right_len = e.length_blocks - left_len - mid_len;
                    if left_len > 0 { new_exts.push(CowFileExtent { logical_block: cur_l, length_blocks: left_len, phys_start_block: cur_p }); cur_l += left_len; cur_p += left_len; }
                    new_exts.push(CowFileExtent { logical_block: cur_l, length_blocks: mid_len, phys_start_block: cur_p }); cur_l += mid_len; cur_p += mid_len;
                    if right_len > 0 { new_exts.push(CowFileExtent { logical_block: cur_l, length_blocks: right_len, phys_start_block: cur_p }); }
                }
                node.extents = new_exts;
            }
        }
        Ok(new_phys_start)
    }

    pub fn unlink(&mut self, oid: u64) -> Result<usize, KeyRollCloneError> {
        let node = self.inodes.get(&oid).ok_or(KeyRollCloneError::NodeNotFound { oid })?.clone();
        if node.kind == CowNodeKind::Directory && !node.children.is_empty() {
            return Err(KeyRollCloneError::DirectoryNotEmpty { oid });
        }
        let mut reclaimed = 0usize;
        for ext in node.extents {
            if self.dec_ref_and_reclaim(ext.phys_start_block)? { reclaimed += ext.length_blocks as usize; }
        }
        if let Some(parent) = self.inodes.get_mut(&node.parent_oid) { parent.children.remove(&node.name); }
        self.inodes.remove(&oid);
        Ok(reclaimed)
    }

    /// Verifies that every physical extent refcount equals the exact number of inode references.
    pub fn verify_refcount_invariants(&self) -> bool {
        let mut counts: BTreeMap<u64, i32> = BTreeMap::new();
        for node in self.inodes.values() {
            for ext in &node.extents { *counts.entry(ext.phys_start_block).or_insert(0) += 1; }
        }
        counts.len() == self.phys_refs.len() && self.phys_refs.iter().all(|(p, e)| counts.get(p).copied().unwrap_or(-1) == e.refcnt)
    }
}
