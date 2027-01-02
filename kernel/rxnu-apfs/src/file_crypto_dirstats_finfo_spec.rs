#![forbid(unsafe_code)]

//! Wave 37 Track 5 (Phase 253): Apple APFS Per-File Crypto State (`j_crypto_key_t` /
//! `j_crypto_val_t`), Directory Statistics (`j_dir_stats_key_t` / `j_dir_stats_val_t`),
//! and File Info Data-Hash (`j_file_info_key_t` / `j_file_info_val_t`) wire codecs.
//!
//! Re-exports the Apple File System Reference 4-bit `j_key_t` record-type constants from
//! `crate::consts` (`APFS_TYPE_CRYPTO_STATE = 7`, `APFS_TYPE_DIR_STATS = 10`,
//! `APFS_TYPE_FILE_INFO = 13`). Note: the Wave 37 prompt listed `5`/`12`/`16`, which conflict
//! with `APFS_TYPE_SIBLING_LINK`/`APFS_TYPE_SIBLING_MAP` and overflow the 4-bit type field
//! (`OBJ_TYPE_SHIFT = 60`, since `16u64 << 60 == 0`).

use alloc::vec::Vec;

pub use crate::consts::{
    APFS_FILE_INFO_DATA_HASH, APFS_TYPE_CRYPTO_STATE, APFS_TYPE_DIR_STATS, APFS_TYPE_FILE_INFO,
    OBJ_ID_MASK, OBJ_TYPE_SHIFT, PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C,
    PROTECTION_CLASS_D, PROTECTION_CLASS_DIR_NONE, PROTECTION_CLASS_F, PROTECTION_CLASS_M,
};
use crate::integrity_seal_fext_spec::sha256_digest;

pub const CRYPTO_STATE_MAJOR_VERSION: u16 = 5;
pub const CRYPTO_STATE_MINOR_VERSION: u16 = 0;
pub const CRYPTO_MAX_PERSISTENT_KEY_LEN: usize = 128;

pub const J_KEY_WIRE_SIZE: usize = 8;
pub const WRAPPED_CRYPTO_STATE_HDR_SIZE: usize = 20;
pub const J_CRYPTO_VAL_HDR_SIZE: usize = 24;
pub const J_DIR_STATS_VAL_WIRE_SIZE: usize = 32;
pub const J_FILE_INFO_KEY_WIRE_SIZE: usize = 16;
pub const J_FILE_DATA_HASH_HDR_SIZE: usize = 3;

pub const APFS_FILE_INFO_TYPE_SHIFT: u32 = 56;
pub const APFS_FILE_INFO_LBA_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
pub const APFS_FILE_INFO_MAX_HASH_SIZE: usize = 64;
pub const APFS_FILE_INFO_SHA256_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMetaSpecError {
    BufferTooShort,
    InvalidRecordType { expected: u8, got: u8 },
    InvalidCryptoVersion { major: u16, minor: u16 },
    InvalidProtectionClass(u32),
    KeyTooLong(u16),
    RefcountOverflow,
    RefcountUnderflow,
    InvalidFileInfoType(u8),
    InvalidHashSize(u8),
    LbaOutOfRange(u64),
    RollupOverflow,
}

/// Packs `(obj_id, record_type)` into an APFS `j_key_t.obj_id_and_type` (`u64` LE).
#[inline]
pub const fn pack_j_key_obj_id_and_type(obj_id: u64, record_type: u8) -> u64 {
    (obj_id & OBJ_ID_MASK) | ((record_type as u64) << OBJ_TYPE_SHIFT)
}

/// Unpacks `(obj_id, record_type)` from an APFS `j_key_t.obj_id_and_type`.
#[inline]
pub const fn unpack_j_key_obj_id_and_type(raw: u64) -> (u64, u8) {
    (raw & OBJ_ID_MASK, (raw >> OBJ_TYPE_SHIFT) as u8)
}

#[inline]
pub const fn is_valid_protection_class(class: u32) -> bool {
    matches!(
        class,
        PROTECTION_CLASS_DIR_NONE
            | PROTECTION_CLASS_A
            | PROTECTION_CLASS_B
            | PROTECTION_CLASS_C
            | PROTECTION_CLASS_D
            | PROTECTION_CLASS_F
            | PROTECTION_CLASS_M
    )
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, FileMetaSpecError> {
    let bytes = buf.get(off..off + 2).ok_or(FileMetaSpecError::BufferTooShort)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, FileMetaSpecError> {
    let bytes = buf.get(off..off + 4).ok_or(FileMetaSpecError::BufferTooShort)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, FileMetaSpecError> {
    let bytes = buf.get(off..off + 8).ok_or(FileMetaSpecError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// APFS `j_crypto_key_t` (`8` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JCryptoKeyWire {
    pub obj_id: u64,
}

impl JCryptoKeyWire {
    pub fn encode_le(&self) -> [u8; J_KEY_WIRE_SIZE] {
        pack_j_key_obj_id_and_type(self.obj_id, APFS_TYPE_CRYPTO_STATE).to_le_bytes()
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        let raw = read_u64_le(buf, 0)?;
        let (obj_id, ty) = unpack_j_key_obj_id_and_type(raw);
        if ty != APFS_TYPE_CRYPTO_STATE {
            return Err(FileMetaSpecError::InvalidRecordType {
                expected: APFS_TYPE_CRYPTO_STATE,
                got: ty,
            });
        }
        Ok(Self { obj_id })
    }
}

/// APFS `wrapped_crypto_state_t` (`20 + key_len` bytes LE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedCryptoStateWire {
    pub major_version: u16,
    pub minor_version: u16,
    pub cpflags: u32,
    pub persistent_class: u32,
    pub key_os_version: u32,
    pub key_revision: u16,
    pub persistent_key: Vec<u8>,
}

impl WrappedCryptoStateWire {
    pub fn new(
        cpflags: u32,
        persistent_class: u32,
        key_os_version: u32,
        key_revision: u16,
        persistent_key: Vec<u8>,
    ) -> Result<Self, FileMetaSpecError> {
        if !is_valid_protection_class(persistent_class) {
            return Err(FileMetaSpecError::InvalidProtectionClass(persistent_class));
        }
        if persistent_key.len() > CRYPTO_MAX_PERSISTENT_KEY_LEN {
            return Err(FileMetaSpecError::KeyTooLong(persistent_key.len() as u16));
        }
        Ok(Self {
            major_version: CRYPTO_STATE_MAJOR_VERSION,
            minor_version: CRYPTO_STATE_MINOR_VERSION,
            cpflags,
            persistent_class,
            key_os_version,
            key_revision,
            persistent_key,
        })
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, FileMetaSpecError> {
        if self.major_version != CRYPTO_STATE_MAJOR_VERSION
            || self.minor_version != CRYPTO_STATE_MINOR_VERSION
        {
            return Err(FileMetaSpecError::InvalidCryptoVersion {
                major: self.major_version,
                minor: self.minor_version,
            });
        }
        if !is_valid_protection_class(self.persistent_class) {
            return Err(FileMetaSpecError::InvalidProtectionClass(self.persistent_class));
        }
        if self.persistent_key.len() > CRYPTO_MAX_PERSISTENT_KEY_LEN {
            return Err(FileMetaSpecError::KeyTooLong(self.persistent_key.len() as u16));
        }
        let mut out = Vec::with_capacity(WRAPPED_CRYPTO_STATE_HDR_SIZE + self.persistent_key.len());
        out.extend_from_slice(&self.major_version.to_le_bytes());
        out.extend_from_slice(&self.minor_version.to_le_bytes());
        out.extend_from_slice(&self.cpflags.to_le_bytes());
        out.extend_from_slice(&self.persistent_class.to_le_bytes());
        out.extend_from_slice(&self.key_os_version.to_le_bytes());
        out.extend_from_slice(&self.key_revision.to_le_bytes());
        out.extend_from_slice(&(self.persistent_key.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.persistent_key);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        if buf.len() < WRAPPED_CRYPTO_STATE_HDR_SIZE {
            return Err(FileMetaSpecError::BufferTooShort);
        }
        let major_version = read_u16_le(buf, 0)?;
        let minor_version = read_u16_le(buf, 2)?;
        if major_version != CRYPTO_STATE_MAJOR_VERSION
            || minor_version != CRYPTO_STATE_MINOR_VERSION
        {
            return Err(FileMetaSpecError::InvalidCryptoVersion {
                major: major_version,
                minor: minor_version,
            });
        }
        let cpflags = read_u32_le(buf, 4)?;
        let persistent_class = read_u32_le(buf, 8)?;
        if !is_valid_protection_class(persistent_class) {
            return Err(FileMetaSpecError::InvalidProtectionClass(persistent_class));
        }
        let key_os_version = read_u32_le(buf, 12)?;
        let key_revision = read_u16_le(buf, 16)?;
        let key_len = read_u16_le(buf, 18)?;
        if (key_len as usize) > CRYPTO_MAX_PERSISTENT_KEY_LEN {
            return Err(FileMetaSpecError::KeyTooLong(key_len));
        }
        let end = WRAPPED_CRYPTO_STATE_HDR_SIZE + (key_len as usize);
        let key_slice = buf
            .get(WRAPPED_CRYPTO_STATE_HDR_SIZE..end)
            .ok_or(FileMetaSpecError::BufferTooShort)?;
        Ok(Self {
            major_version,
            minor_version,
            cpflags,
            persistent_class,
            key_os_version,
            key_revision,
            persistent_key: key_slice.to_vec(),
        })
    }
}

/// APFS `j_crypto_val_t` (`4`-byte `refcnt` + `wrapped_crypto_state_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JCryptoValWire {
    pub refcnt: u32,
    pub state: WrappedCryptoStateWire,
}

impl JCryptoValWire {
    pub fn encode_le(&self) -> Result<Vec<u8>, FileMetaSpecError> {
        let state_bytes = self.state.encode_le()?;
        let mut out = Vec::with_capacity(J_CRYPTO_VAL_HDR_SIZE + self.state.persistent_key.len());
        out.extend_from_slice(&self.refcnt.to_le_bytes());
        out.extend_from_slice(&state_bytes);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        if buf.len() < J_CRYPTO_VAL_HDR_SIZE {
            return Err(FileMetaSpecError::BufferTooShort);
        }
        let refcnt = read_u32_le(buf, 0)?;
        let state = WrappedCryptoStateWire::decode_le(&buf[4..])?;
        Ok(Self { refcnt, state })
    }

    /// Increments `refcnt`, failing cleanly on `u32` overflow.
    pub fn retain(&mut self) -> Result<u32, FileMetaSpecError> {
        self.refcnt = self.refcnt.checked_add(1).ok_or(FileMetaSpecError::RefcountOverflow)?;
        Ok(self.refcnt)
    }

    /// Decrements `refcnt`, failing cleanly if already zero.
    pub fn release(&mut self) -> Result<u32, FileMetaSpecError> {
        self.refcnt = self.refcnt.checked_sub(1).ok_or(FileMetaSpecError::RefcountUnderflow)?;
        Ok(self.refcnt)
    }
}

/// APFS `j_dir_stats_key_t` (`8` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JDirStatsKeyWire {
    pub obj_id: u64,
}

impl JDirStatsKeyWire {
    pub fn encode_le(&self) -> [u8; J_KEY_WIRE_SIZE] {
        pack_j_key_obj_id_and_type(self.obj_id, APFS_TYPE_DIR_STATS).to_le_bytes()
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        let raw = read_u64_le(buf, 0)?;
        let (obj_id, ty) = unpack_j_key_obj_id_and_type(raw);
        if ty != APFS_TYPE_DIR_STATS {
            return Err(FileMetaSpecError::InvalidRecordType {
                expected: APFS_TYPE_DIR_STATS,
                got: ty,
            });
        }
        Ok(Self { obj_id })
    }
}

/// APFS `j_dir_stats_val_t` (`32` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JDirStatsValWire {
    pub num_children: u64,
    pub total_size: u64,
    pub chained_key: u64,
    pub gen_count: u64,
}

impl JDirStatsValWire {
    pub fn encode_le(&self) -> [u8; J_DIR_STATS_VAL_WIRE_SIZE] {
        let mut out = [0u8; J_DIR_STATS_VAL_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.num_children.to_le_bytes());
        out[8..16].copy_from_slice(&self.total_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.chained_key.to_le_bytes());
        out[24..32].copy_from_slice(&self.gen_count.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        if buf.len() < J_DIR_STATS_VAL_WIRE_SIZE {
            return Err(FileMetaSpecError::BufferTooShort);
        }
        Ok(Self {
            num_children: read_u64_le(buf, 0)?,
            total_size: read_u64_le(buf, 8)?,
            chained_key: read_u64_le(buf, 16)?,
            gen_count: read_u64_le(buf, 24)?,
        })
    }

    /// Recursively rolls up direct file sizes and child directory stats into a parent record.
    pub fn rollup_children(
        direct_file_sizes: &[u64],
        subdirs: &[JDirStatsValWire],
        chained_key: u64,
        gen_count: u64,
    ) -> Result<Self, FileMetaSpecError> {
        let mut num_children: u64 = direct_file_sizes.len() as u64;
        let mut total_size: u64 = 0;

        for &sz in direct_file_sizes {
            total_size = total_size.checked_add(sz).ok_or(FileMetaSpecError::RollupOverflow)?;
        }
        for sub in subdirs {
            num_children = num_children
                .checked_add(1)
                .and_then(|n| n.checked_add(sub.num_children))
                .ok_or(FileMetaSpecError::RollupOverflow)?;
            total_size = total_size
                .checked_add(sub.total_size)
                .ok_or(FileMetaSpecError::RollupOverflow)?;
        }

        Ok(Self {
            num_children,
            total_size,
            chained_key,
            gen_count,
        })
    }
}

/// APFS `j_file_info_key_t` (`16` bytes LE: `hdr` + packed `(info_type << 56) | lba`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JFileInfoKeyWire {
    pub obj_id: u64,
    pub info_type: u8,
    pub lba: u64,
}

impl JFileInfoKeyWire {
    pub fn encode_le(&self) -> Result<[u8; J_FILE_INFO_KEY_WIRE_SIZE], FileMetaSpecError> {
        if self.info_type != APFS_FILE_INFO_DATA_HASH {
            return Err(FileMetaSpecError::InvalidFileInfoType(self.info_type));
        }
        if self.lba > APFS_FILE_INFO_LBA_MASK {
            return Err(FileMetaSpecError::LbaOutOfRange(self.lba));
        }
        let mut out = [0u8; J_FILE_INFO_KEY_WIRE_SIZE];
        let hdr = pack_j_key_obj_id_and_type(self.obj_id, APFS_TYPE_FILE_INFO);
        let info_and_lba = ((self.info_type as u64) << APFS_FILE_INFO_TYPE_SHIFT) | self.lba;
        out[0..8].copy_from_slice(&hdr.to_le_bytes());
        out[8..16].copy_from_slice(&info_and_lba.to_le_bytes());
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        if buf.len() < J_FILE_INFO_KEY_WIRE_SIZE {
            return Err(FileMetaSpecError::BufferTooShort);
        }
        let (obj_id, ty) = unpack_j_key_obj_id_and_type(read_u64_le(buf, 0)?);
        if ty != APFS_TYPE_FILE_INFO {
            return Err(FileMetaSpecError::InvalidRecordType {
                expected: APFS_TYPE_FILE_INFO,
                got: ty,
            });
        }
        let info_and_lba = read_u64_le(buf, 8)?;
        let info_type = (info_and_lba >> APFS_FILE_INFO_TYPE_SHIFT) as u8;
        if info_type != APFS_FILE_INFO_DATA_HASH {
            return Err(FileMetaSpecError::InvalidFileInfoType(info_type));
        }
        let lba = info_and_lba & APFS_FILE_INFO_LBA_MASK;
        Ok(Self {
            obj_id,
            info_type,
            lba,
        })
    }
}

/// APFS `j_file_data_hash_val_t` inside `j_file_info_val_t` (`3 + hash_size` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JFileDataHashValWire {
    pub hashed_len: u16,
    pub hash_size: u8,
    pub hash: [u8; APFS_FILE_INFO_MAX_HASH_SIZE],
}

impl JFileDataHashValWire {
    pub fn new_sha256(hashed_len: u16, digest: [u8; APFS_FILE_INFO_SHA256_SIZE]) -> Self {
        let mut hash = [0u8; APFS_FILE_INFO_MAX_HASH_SIZE];
        hash[..APFS_FILE_INFO_SHA256_SIZE].copy_from_slice(&digest);
        Self {
            hashed_len,
            hash_size: APFS_FILE_INFO_SHA256_SIZE as u8,
            hash,
        }
    }

    pub fn hash_bytes(&self) -> &[u8] {
        let n = (self.hash_size as usize).min(APFS_FILE_INFO_MAX_HASH_SIZE);
        &self.hash[..n]
    }

    pub fn encode_le(&self) -> Result<Vec<u8>, FileMetaSpecError> {
        if self.hash_size == 0 || (self.hash_size as usize) > APFS_FILE_INFO_MAX_HASH_SIZE {
            return Err(FileMetaSpecError::InvalidHashSize(self.hash_size));
        }
        let mut out = Vec::with_capacity(J_FILE_DATA_HASH_HDR_SIZE + self.hash_size as usize);
        out.extend_from_slice(&self.hashed_len.to_le_bytes());
        out.push(self.hash_size);
        out.extend_from_slice(&self.hash[..self.hash_size as usize]);
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FileMetaSpecError> {
        if buf.len() < J_FILE_DATA_HASH_HDR_SIZE {
            return Err(FileMetaSpecError::BufferTooShort);
        }
        let hashed_len = read_u16_le(buf, 0)?;
        let hash_size = buf[2];
        if hash_size == 0 || (hash_size as usize) > APFS_FILE_INFO_MAX_HASH_SIZE {
            return Err(FileMetaSpecError::InvalidHashSize(hash_size));
        }
        let end = J_FILE_DATA_HASH_HDR_SIZE + (hash_size as usize);
        let digest_slice = buf
            .get(J_FILE_DATA_HASH_HDR_SIZE..end)
            .ok_or(FileMetaSpecError::BufferTooShort)?;
        let mut hash = [0u8; APFS_FILE_INFO_MAX_HASH_SIZE];
        hash[..hash_size as usize].copy_from_slice(digest_slice);
        Ok(Self {
            hashed_len,
            hash_size,
            hash,
        })
    }

    /// Verifies an extent payload against this record using pure-Rust SHA-256.
    pub fn verify_extent_sha256(&self, data: &[u8]) -> bool {
        if self.hash_size != (APFS_FILE_INFO_SHA256_SIZE as u8) {
            return false;
        }
        let len = self.hashed_len as usize;
        if data.len() < len {
            return false;
        }
        let calc = sha256_digest(&data[..len]);
        self.hash[..APFS_FILE_INFO_SHA256_SIZE] == calc
    }
}
