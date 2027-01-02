#![forbid(unsafe_code)]

//! Wave 42 Track 5 (Phase 303): Apple APFS File-Extent Mapping & Sealed-Volume (`SSV`)
//! `fext_tree` Multi-Extent Byte-Range Resolver with sparse-hole detection and `AES-XTS`
//! 512-byte sector tweak computation.

use alloc::vec::Vec;

pub use crate::consts::{
    APFS_TYPE_FILE_EXTENT, FEXT_CRYPTO_ID_IS_TWEAK, J_FILE_EXTENT_FLAGS_SHIFT,
    J_FILE_EXTENT_LEN_MASK, OBJ_ID_MASK, OBJ_TYPE_SHIFT,
};
pub use crate::integrity_seal_fext_spec::{
    FextTreeKeyWire, FextTreeValWire, FEXT_FLAGS_SHIFT, FEXT_TREE_KEY_WIRE_SIZE,
    FEXT_TREE_VAL_WIRE_SIZE,
};

pub const J_FILE_EXTENT_KEY_WIRE_SIZE: usize = 16;
pub const J_FILE_EXTENT_VAL_WIRE_SIZE: usize = 24;
pub const AES_XTS_SECTOR_SIZE: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FextRangeError {
    BufferTooShort,
    InvalidRecordType { expected: u8, got: u8 },
    InvalidBlockSize(u64),
    RangeOverflow,
    ObjectIdOutOfRange(u64),
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, FextRangeError> {
    let b = buf.get(off..off + 8).ok_or(FextRangeError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// APFS `j_file_extent_key_t` (`16` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JFileExtentKeyWire {
    pub obj_id: u64,
    pub logical_addr: u64,
}

impl JFileExtentKeyWire {
    pub fn encode_le(&self) -> Result<[u8; J_FILE_EXTENT_KEY_WIRE_SIZE], FextRangeError> {
        if self.obj_id > OBJ_ID_MASK {
            return Err(FextRangeError::ObjectIdOutOfRange(self.obj_id));
        }
        let mut out = [0u8; J_FILE_EXTENT_KEY_WIRE_SIZE];
        let hdr = (self.obj_id & OBJ_ID_MASK) | ((APFS_TYPE_FILE_EXTENT as u64) << OBJ_TYPE_SHIFT);
        out[0..8].copy_from_slice(&hdr.to_le_bytes());
        out[8..16].copy_from_slice(&self.logical_addr.to_le_bytes());
        Ok(out)
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FextRangeError> {
        if buf.len() < J_FILE_EXTENT_KEY_WIRE_SIZE {
            return Err(FextRangeError::BufferTooShort);
        }
        let hdr = read_u64_le(buf, 0)?;
        let ty = (hdr >> OBJ_TYPE_SHIFT) as u8;
        if ty != APFS_TYPE_FILE_EXTENT {
            return Err(FextRangeError::InvalidRecordType {
                expected: APFS_TYPE_FILE_EXTENT,
                got: ty,
            });
        }
        Ok(Self {
            obj_id: hdr & OBJ_ID_MASK,
            logical_addr: read_u64_le(buf, 8)?,
        })
    }
}

/// APFS `j_file_extent_val_t` (`24` bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JFileExtentValWire {
    pub len_and_flags: u64,
    pub phys_block_num: u64,
    pub crypto_id: u64,
}

impl JFileExtentValWire {
    pub fn new(byte_len: u64, flags: u8, phys_block_num: u64, crypto_id: u64) -> Self {
        let len_and_flags =
            (byte_len & J_FILE_EXTENT_LEN_MASK) | ((flags as u64) << J_FILE_EXTENT_FLAGS_SHIFT);
        Self {
            len_and_flags,
            phys_block_num,
            crypto_id,
        }
    }

    #[inline]
    pub const fn byte_len(&self) -> u64 {
        self.len_and_flags & J_FILE_EXTENT_LEN_MASK
    }

    #[inline]
    pub const fn flags(&self) -> u8 {
        (self.len_and_flags >> J_FILE_EXTENT_FLAGS_SHIFT) as u8
    }

    #[inline]
    pub const fn is_crypto_id_tweak(&self) -> bool {
        ((self.flags() as u64) & FEXT_CRYPTO_ID_IS_TWEAK) != 0
    }

    #[inline]
    pub const fn is_sparse(&self) -> bool {
        self.phys_block_num == 0
    }

    pub fn encode_le(&self) -> [u8; J_FILE_EXTENT_VAL_WIRE_SIZE] {
        let mut out = [0u8; J_FILE_EXTENT_VAL_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.len_and_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.phys_block_num.to_le_bytes());
        out[16..24].copy_from_slice(&self.crypto_id.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, FextRangeError> {
        if buf.len() < J_FILE_EXTENT_VAL_WIRE_SIZE {
            return Err(FextRangeError::BufferTooShort);
        }
        Ok(Self {
            len_and_flags: read_u64_le(buf, 0)?,
            phys_block_num: read_u64_le(buf, 8)?,
            crypto_id: read_u64_le(buf, 16)?,
        })
    }
}

/// Normalized extent entry sourced from either `j_file_extent_*` or sealed `fext_tree_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnifiedExtentEntry {
    pub logical_addr: u64,
    pub byte_len: u64,
    pub phys_block_num: u64,
    pub crypto_id: u64,
    pub is_crypto_id_tweak: bool,
}

impl UnifiedExtentEntry {
    pub const fn from_j_file_extent(key: JFileExtentKeyWire, val: JFileExtentValWire) -> Self {
        Self {
            logical_addr: key.logical_addr,
            byte_len: val.byte_len(),
            phys_block_num: val.phys_block_num,
            crypto_id: val.crypto_id,
            is_crypto_id_tweak: val.is_crypto_id_tweak(),
        }
    }

    pub const fn from_fext_tree(key: FextTreeKeyWire, val: FextTreeValWire) -> Self {
        Self {
            logical_addr: key.logical_addr,
            byte_len: val.byte_len(),
            phys_block_num: val.phys_block_num,
            crypto_id: key.private_id,
            is_crypto_id_tweak: val.is_crypto_id_tweak(),
        }
    }
}

/// Scatter-gather output slice for an arbitrary logical byte-range read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentSlice {
    Mapped {
        file_offset: u64,
        len: u64,
        phys_block_num: u64,
        block_offset: u64,
        aes_xts_tweak_sector: u64,
        uses_crypto_id_tweak: bool,
    },
    SparseZeroHole {
        file_offset: u64,
        len: u64,
    },
}

/// Computes the APFS `AES-XTS` 512-byte sector tweak for a mapped byte offset.
pub fn compute_aes_xts_tweak(
    phys_block_num: u64,
    block_size: u64,
    block_offset: u64,
    crypto_id: u64,
    is_crypto_id_tweak: bool,
) -> Result<u64, FextRangeError> {
    if block_size < AES_XTS_SECTOR_SIZE || (block_size % AES_XTS_SECTOR_SIZE) != 0 {
        return Err(FextRangeError::InvalidBlockSize(block_size));
    }
    let subsector = block_offset / AES_XTS_SECTOR_SIZE;
    if is_crypto_id_tweak {
        crypto_id
            .checked_add(subsector)
            .ok_or(FextRangeError::RangeOverflow)
    } else {
        let secs_per_blk = block_size / AES_XTS_SECTOR_SIZE;
        phys_block_num
            .checked_mul(secs_per_blk)
            .and_then(|base| base.checked_add(subsector))
            .ok_or(FextRangeError::RangeOverflow)
    }
}

/// Decomposes `[file_offset, file_offset + byte_len)` into ordered mapped slices and
/// implicit sparse zero-holes across non-contiguous physical extents.
pub fn resolve_file_byte_range(
    extents: &[UnifiedExtentEntry],
    file_offset: u64,
    byte_len: u64,
    block_size: u64,
) -> Result<Vec<ExtentSlice>, FextRangeError> {
    if block_size < AES_XTS_SECTOR_SIZE || (block_size % AES_XTS_SECTOR_SIZE) != 0 {
        return Err(FextRangeError::InvalidBlockSize(block_size));
    }
    let req_end = file_offset
        .checked_add(byte_len)
        .ok_or(FextRangeError::RangeOverflow)?;
    if byte_len == 0 {
        return Ok(Vec::new());
    }

    let mut sorted = extents.to_vec();
    sorted.sort_by_key(|e| e.logical_addr);

    let mut out = Vec::new();
    let mut cursor = file_offset;

    for ext in sorted {
        if ext.byte_len == 0 {
            continue;
        }
        let ext_end = ext
            .logical_addr
            .checked_add(ext.byte_len)
            .ok_or(FextRangeError::RangeOverflow)?;
        if ext_end <= cursor {
            continue;
        }
        if ext.logical_addr >= req_end {
            break;
        }
        if ext.logical_addr > cursor {
            let hole_len = ext.logical_addr - cursor;
            out.push(ExtentSlice::SparseZeroHole {
                file_offset: cursor,
                len: hole_len,
            });
            cursor = ext.logical_addr;
        }

        let slice_end = ext_end.min(req_end);
        let slice_len = slice_end - cursor;
        if ext.phys_block_num == 0 {
            out.push(ExtentSlice::SparseZeroHole {
                file_offset: cursor,
                len: slice_len,
            });
        } else {
            let block_offset = cursor - ext.logical_addr;
            let tweak = compute_aes_xts_tweak(
                ext.phys_block_num,
                block_size,
                block_offset,
                ext.crypto_id,
                ext.is_crypto_id_tweak,
            )?;
            out.push(ExtentSlice::Mapped {
                file_offset: cursor,
                len: slice_len,
                phys_block_num: ext.phys_block_num,
                block_offset,
                aes_xts_tweak_sector: tweak,
                uses_crypto_id_tweak: ext.is_crypto_id_tweak,
            });
        }
        cursor = slice_end;
        if cursor >= req_end {
            break;
        }
    }

    if cursor < req_end {
        out.push(ExtentSlice::SparseZeroHole {
            file_offset: cursor,
            len: req_end - cursor,
        });
    }

    Ok(out)
}
