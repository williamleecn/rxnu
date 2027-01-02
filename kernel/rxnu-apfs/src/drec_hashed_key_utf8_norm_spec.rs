#![forbid(unsafe_code)]

//! Wave 40 Track 5 (Phase 283): Apple APFS `j_drec_hashed_key_t` (`22`-bit Castagnoli CRC-32C
//! UTF-8 NFD directory hash & B-Tree ordering) and `j_drec_val_t` (`file_id`, `date_added`,
//! `flags`, optional `xf_blob_t` tail) wire codec + in-memory directory lookup table.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

pub use crate::consts::{
    APFS_TYPE_DIR_REC, DREC_TYPE_MASK, DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK,
    DT_UNKNOWN, OBJ_ID_MASK, OBJ_TYPE_SHIFT,
};
pub use crate::hash::{
    apfs_drec_hash22, apfs_drec_name_len_and_hash, apfs_names_equal, crc32c_update_raw,
};

pub const DT_WHT: u16 = 14;
pub const J_DREC_LEN_MASK: u32 = 0x0000_03FF;
pub const J_DREC_HASH_MASK: u32 = 0xFFFF_FC00;
pub const J_DREC_HASH_SHIFT: u32 = 10;
pub const J_DREC_HASHED_KEY_HDR_SIZE: usize = 12; // 8B j_key_t + 4B name_len_and_hash
pub const J_DREC_VAL_FIXED_SIZE: usize = 18; // 8B file_id + 8B date_added + 2B flags

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrecSpecError {
    BufferTooShort,
    InvalidRecordType { expected: u8, got: u8 },
    NameTooLong(usize),
    MissingNulTerminator,
    InvalidUtf8,
    LengthMismatch { header: usize, actual: usize },
    ParentOidOutOfRange(u64),
    DuplicateEntry,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, DrecSpecError> {
    let b = buf.get(off..off + 2).ok_or(DrecSpecError::BufferTooShort)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, DrecSpecError> {
    let b = buf.get(off..off + 4).ok_or(DrecSpecError::BufferTooShort)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, DrecSpecError> {
    let b = buf.get(off..off + 8).ok_or(DrecSpecError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Decomposes a UTF-8 filename into Unicode NFD `u32` scalar codepoints (ASCII, Latin-1/Extended
/// accents, Hangul `U+AC00..=U+D7A3` L/V/T Jamo, CJK/symbol passthrough), optionally case-folded.
pub fn normalize_utf8_nfd_scalars(name: &str, case_insensitive: bool) -> Vec<u32> {
    let mut out = Vec::with_capacity(name.len());
    for ch in name.chars() {
        let mut cp = ch as u32;
        if case_insensitive {
            if (0x0041..=0x005A).contains(&cp)
                || (0x00C0..=0x00D6).contains(&cp)
                || (0x00D8..=0x00DE).contains(&cp)
            {
                cp += 0x20;
            }
        }
        if (0xAC00..=0xD7A3).contains(&cp) {
            let s_idx = cp - 0xAC00;
            let l = 0x1100 + s_idx / 588;
            let v = 0x1161 + (s_idx % 588) / 28;
            let t = s_idx % 28;
            out.push(l);
            out.push(v);
            if t != 0 {
                out.push(0x11A7 + t);
            }
            continue;
        }
        match cp {
            0x00E0 => out.extend_from_slice(&[0x0061, 0x0300]),
            0x00E1 => out.extend_from_slice(&[0x0061, 0x0301]),
            0x00E2 => out.extend_from_slice(&[0x0061, 0x0302]),
            0x00E3 => out.extend_from_slice(&[0x0061, 0x0303]),
            0x00E4 => out.extend_from_slice(&[0x0061, 0x0308]),
            0x00E5 => out.extend_from_slice(&[0x0061, 0x030A]),
            0x00E7 => out.extend_from_slice(&[0x0063, 0x0327]),
            0x00E8 => out.extend_from_slice(&[0x0065, 0x0300]),
            0x00E9 => out.extend_from_slice(&[0x0065, 0x0301]),
            0x00EA => out.extend_from_slice(&[0x0065, 0x0302]),
            0x00EB => out.extend_from_slice(&[0x0065, 0x0308]),
            0x00EC => out.extend_from_slice(&[0x0069, 0x0300]),
            0x00ED => out.extend_from_slice(&[0x0069, 0x0301]),
            0x00EE => out.extend_from_slice(&[0x0069, 0x0302]),
            0x00EF => out.extend_from_slice(&[0x0069, 0x0308]),
            0x00F1 => out.extend_from_slice(&[0x006E, 0x0303]),
            0x00F2 => out.extend_from_slice(&[0x006F, 0x0300]),
            0x00F3 => out.extend_from_slice(&[0x006F, 0x0301]),
            0x00F4 => out.extend_from_slice(&[0x006F, 0x0302]),
            0x00F5 => out.extend_from_slice(&[0x006F, 0x0303]),
            0x00F6 => out.extend_from_slice(&[0x006F, 0x0308]),
            0x00F9 => out.extend_from_slice(&[0x0075, 0x0300]),
            0x00FA => out.extend_from_slice(&[0x0075, 0x0301]),
            0x00FB => out.extend_from_slice(&[0x0075, 0x0302]),
            0x00FC => out.extend_from_slice(&[0x0075, 0x0308]),
            0x00FD => out.extend_from_slice(&[0x0079, 0x0301]),
            0x00FF => out.extend_from_slice(&[0x0079, 0x0308]),
            0x00C0 => out.extend_from_slice(&[0x0041, 0x0300]),
            0x00C1 => out.extend_from_slice(&[0x0041, 0x0301]),
            0x00C9 => out.extend_from_slice(&[0x0045, 0x0301]),
            _ => out.push(cp),
        }
    }
    out
}

/// Computes the APFS 22-bit CRC-32C hash over NFD UTF-32LE scalars without final XOR.
pub fn compute_drec_hash22_nfd(name: &str, case_insensitive: bool) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for cp in normalize_utf8_nfd_scalars(name, case_insensitive) {
        crc = crc32c_update_raw(crc, &cp.to_le_bytes());
    }
    crc & (J_DREC_HASH_MASK >> J_DREC_HASH_SHIFT)
}

/// Apple APFS `j_drec_hashed_key_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JDrecHashedKeyWire {
    pub parent_oid: u64,
    pub name_len_and_hash: u32,
    pub name: String,
}

impl JDrecHashedKeyWire {
    pub fn new(parent_oid: u64, name: &str, case_insensitive: bool) -> Result<Self, DrecSpecError> {
        if parent_oid > OBJ_ID_MASK {
            return Err(DrecSpecError::ParentOidOutOfRange(parent_oid));
        }
        let len_with_nul = name.len().saturating_add(1);
        if len_with_nul > (J_DREC_LEN_MASK as usize) {
            return Err(DrecSpecError::NameTooLong(len_with_nul));
        }
        let hash22 = compute_drec_hash22_nfd(name, case_insensitive);
        let name_len_and_hash = (hash22 << J_DREC_HASH_SHIFT) | ((len_with_nul as u32) & J_DREC_LEN_MASK);
        Ok(Self {
            parent_oid,
            name_len_and_hash,
            name: String::from(name),
        })
    }

    #[inline]
    pub const fn hash_22bit(&self) -> u32 {
        (self.name_len_and_hash & J_DREC_HASH_MASK) >> J_DREC_HASH_SHIFT
    }

    #[inline]
    pub const fn name_len_with_nul(&self) -> u32 {
        self.name_len_and_hash & J_DREC_LEN_MASK
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, DrecSpecError> {
        if self.parent_oid > OBJ_ID_MASK {
            return Err(DrecSpecError::ParentOidOutOfRange(self.parent_oid));
        }
        let len_with_nul = self.name.len().saturating_add(1);
        if len_with_nul > (J_DREC_LEN_MASK as usize) {
            return Err(DrecSpecError::NameTooLong(len_with_nul));
        }
        let mut out = Vec::with_capacity(J_DREC_HASHED_KEY_HDR_SIZE + len_with_nul);
        let hdr = (self.parent_oid & OBJ_ID_MASK) | ((APFS_TYPE_DIR_REC as u64) << OBJ_TYPE_SHIFT);
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(&self.name_len_and_hash.to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out.push(0);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, DrecSpecError> {
        if buf.len() < J_DREC_HASHED_KEY_HDR_SIZE {
            return Err(DrecSpecError::BufferTooShort);
        }
        let hdr = read_u64_le(buf, 0)?;
        let ty = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if ty != APFS_TYPE_DIR_REC {
            return Err(DrecSpecError::InvalidRecordType {
                expected: APFS_TYPE_DIR_REC,
                got: ty,
            });
        }
        let parent_oid = hdr & OBJ_ID_MASK;
        let name_len_and_hash = read_u32_le(buf, 8)?;
        let name_len = (name_len_and_hash & J_DREC_LEN_MASK) as usize;
        if name_len == 0 {
            return Err(DrecSpecError::MissingNulTerminator);
        }
        let raw_name = buf
            .get(J_DREC_HASHED_KEY_HDR_SIZE..J_DREC_HASHED_KEY_HDR_SIZE + name_len)
            .ok_or(DrecSpecError::LengthMismatch {
                header: name_len,
                actual: buf.len().saturating_sub(J_DREC_HASHED_KEY_HDR_SIZE),
            })?;
        if *raw_name.last().unwrap_or(&1) != 0 {
            return Err(DrecSpecError::MissingNulTerminator);
        }
        let s = core::str::from_utf8(&raw_name[..name_len - 1])
            .map_err(|_| DrecSpecError::InvalidUtf8)?;
        Ok(Self {
            parent_oid,
            name_len_and_hash,
            name: String::from(s),
        })
    }

    /// B-Tree key ordering: `(parent_oid, hash_22bit, normalized_utf8)`.
    pub fn cmp_btree_order(&self, other: &Self, case_insensitive: bool) -> Ordering {
        match self.parent_oid.cmp(&other.parent_oid) {
            Ordering::Equal => match self.hash_22bit().cmp(&other.hash_22bit()) {
                Ordering::Equal => {
                    let a = normalize_utf8_nfd_scalars(&self.name, case_insensitive);
                    let b = normalize_utf8_nfd_scalars(&other.name, case_insensitive);
                    a.cmp(&b)
                }
                non_eq => non_eq,
            },
            non_eq => non_eq,
        }
    }
}

/// Apple APFS `j_drec_val_t` (`18`B fixed header + optional `xf_blob_t` tail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JDrecValWire {
    pub file_id: u64,
    pub date_added: u64,
    pub flags: u16,
    pub xfields: Vec<u8>,
}

impl JDrecValWire {
    #[inline]
    pub const fn entry_type(&self) -> u16 {
        self.flags & DREC_TYPE_MASK
    }

    pub fn encode_le(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(J_DREC_VAL_FIXED_SIZE + self.xfields.len());
        out.extend_from_slice(&self.file_id.to_le_bytes());
        out.extend_from_slice(&self.date_added.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.xfields);
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, DrecSpecError> {
        if buf.len() < J_DREC_VAL_FIXED_SIZE {
            return Err(DrecSpecError::BufferTooShort);
        }
        Ok(Self {
            file_id: read_u64_le(buf, 0)?,
            date_added: read_u64_le(buf, 8)?,
            flags: read_u16_le(buf, 16)?,
            xfields: buf[J_DREC_VAL_FIXED_SIZE..].to_vec(),
        })
    }
}

/// In-memory directory table keyed by `(parent_oid, hash_22bit, normalized_scalars)`.
#[derive(Debug, Clone)]
pub struct DrecDirectoryTable {
    case_insensitive: bool,
    entries: BTreeMap<(u64, u32, Vec<u32>), (JDrecHashedKeyWire, JDrecValWire)>,
}

impl DrecDirectoryTable {
    pub fn new(case_insensitive: bool) -> Self {
        Self {
            case_insensitive,
            entries: BTreeMap::new(),
        }
    }

    fn key_tuple(&self, parent_oid: u64, name: &str) -> (u64, u32, Vec<u32>) {
        let hash22 = compute_drec_hash22_nfd(name, self.case_insensitive);
        let norm = normalize_utf8_nfd_scalars(name, self.case_insensitive);
        (parent_oid, hash22, norm)
    }

    pub fn insert(&mut self, parent_oid: u64, name: &str, val: JDrecValWire) -> Result<(), DrecSpecError> {
        let k = self.key_tuple(parent_oid, name);
        if self.entries.contains_key(&k) {
            return Err(DrecSpecError::DuplicateEntry);
        }
        let key_wire = JDrecHashedKeyWire::new(parent_oid, name, self.case_insensitive)?;
        self.entries.insert(k, (key_wire, val));
        Ok(())
    }

    pub fn lookup(&self, parent_oid: u64, name: &str) -> Option<&(JDrecHashedKeyWire, JDrecValWire)> {
        let k = self.key_tuple(parent_oid, name);
        self.entries.get(&k)
    }

    pub fn remove(&mut self, parent_oid: u64, name: &str) -> Option<(JDrecHashedKeyWire, JDrecValWire)> {
        let k = self.key_tuple(parent_oid, name);
        self.entries.remove(&k)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter_sorted(&self) -> impl Iterator<Item = (&JDrecHashedKeyWire, &JDrecValWire)> {
        self.entries.values().map(|(k, v)| (k, v))
    }
}
