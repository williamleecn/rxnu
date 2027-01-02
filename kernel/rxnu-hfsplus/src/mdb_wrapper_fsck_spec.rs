#![forbid(unsafe_code)]

//! Apple TN1150 Classic HFS Master Directory Block (`MDB` `"BD"` -> `"H+"` wrapper)
//! codec and `fsck_hfs`-style `HFSPlusVolumeHeader` structural & health validator.

pub use crate::consts::{
    HFSX_SIG_WORD, HFSX_VERSION, HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION, HFS_VOL_HARDWARE_LOCK_MASK,
    HFS_VOL_INCONSISTENT_MASK, HFS_VOL_JOURNALED_MASK, HFS_VOL_SOFTWARE_LOCK_MASK,
    HFS_VOL_UNMOUNTED_MASK, VOLUME_HEADER_SIZE,
};

/// Classic HFS Master Directory Block signature (`"BD"`).
pub const HFS_MDB_SIG_WORD: u16 = 0x4244;

/// Fixed wire size of `HFSMasterDirectoryBlock` (`162` bytes BE at byte offset `1024`).
pub const HFS_MDB_WIRE_SIZE: usize = 162;

/// Sector size in bytes used by HFS `drAlBlSt`.
pub const HFS_SECTOR_SIZE: u64 = 512;

/// Legacy boot-volume inconsistent attribute bit (`1 << 11`, `kHFSBootVolumeInconsistentBit`).
pub const HFS_VOL_BOOT_INCONSISTENT_MASK: u32 = 1u32 << 11;

/// Maximum valid HFS+ allocation block size (`1 MiB`).
pub const HFS_MAX_BLOCK_SIZE: u32 = 1_048_576;

/// Errors returned by MDB wrapper parsing and `fsck_hfs` volume-header validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdbFsckError {
    /// Input buffer is shorter than the required wire structure size.
    Truncated,
    /// Classic HFS or HFS+/HFSX signature word is invalid.
    InvalidSignature,
    /// Volume version does not match signature (`4` for `H+`, `5` for `HX`).
    InvalidVersion,
    /// Embedded wrapper block size or extent count is zero.
    InvalidWrapperGeometry,
    /// Allocation block size is not a power of two within `512..=1_048_576`.
    InvalidBlockSize,
    /// `free_blocks > total_blocks`.
    InvalidFreeCount,
    /// `total_blocks * block_size` exceeds the containing partition byte size.
    ExceedsPartition,
    /// A special B-Tree fork extent descriptor exceeds `total_blocks`.
    ExtentOutOfBounds,
    /// Arithmetic overflow during byte offset/size computation.
    Overflow,
}

#[inline]
fn rd_u16_be(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Big-endian on-disk `HFSMasterDirectoryBlock` (`162` bytes at sector 2 / offset `1024`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsMasterDirectoryBlockWire {
    pub dr_sig_word: u16,
    pub dr_cr_date: u32,
    pub dr_ls_mod: u32,
    pub dr_atrb: u16,
    pub dr_nm_fls: u16,
    pub dr_al_blk_siz: u32,
    pub dr_al_bl_st: u16,
    pub dr_embed_sig_word: u16,
    pub dr_embed_extent_start_block: u16,
    pub dr_embed_extent_block_count: u16,
}

impl HfsMasterDirectoryBlockWire {
    pub fn encode_be(&self) -> [u8; HFS_MDB_WIRE_SIZE] {
        let mut out = [0u8; HFS_MDB_WIRE_SIZE];
        out[0..2].copy_from_slice(&self.dr_sig_word.to_be_bytes());
        out[2..6].copy_from_slice(&self.dr_cr_date.to_be_bytes());
        out[6..10].copy_from_slice(&self.dr_ls_mod.to_be_bytes());
        out[10..12].copy_from_slice(&self.dr_atrb.to_be_bytes());
        out[12..14].copy_from_slice(&self.dr_nm_fls.to_be_bytes());
        out[20..24].copy_from_slice(&self.dr_al_blk_siz.to_be_bytes());
        out[28..30].copy_from_slice(&self.dr_al_bl_st.to_be_bytes());
        out[124..126].copy_from_slice(&self.dr_embed_sig_word.to_be_bytes());
        out[126..128].copy_from_slice(&self.dr_embed_extent_start_block.to_be_bytes());
        out[128..130].copy_from_slice(&self.dr_embed_extent_block_count.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, MdbFsckError> {
        if buf.len() < HFS_MDB_WIRE_SIZE {
            return Err(MdbFsckError::Truncated);
        }
        Ok(Self {
            dr_sig_word: rd_u16_be(buf, 0),
            dr_cr_date: rd_u32_be(buf, 2),
            dr_ls_mod: rd_u32_be(buf, 6),
            dr_atrb: rd_u16_be(buf, 10),
            dr_nm_fls: rd_u16_be(buf, 12),
            dr_al_blk_siz: rd_u32_be(buf, 20),
            dr_al_bl_st: rd_u16_be(buf, 28),
            dr_embed_sig_word: rd_u16_be(buf, 124),
            dr_embed_extent_start_block: rd_u16_be(buf, 126),
            dr_embed_extent_block_count: rd_u16_be(buf, 128),
        })
    }
}

/// Calculates the exact embedded HFS+/HFSX partition `(byte_offset, byte_len)` inside a
/// Classic HFS wrapper volume per TN1150:
/// `byte_offset = dr_al_bl_st * 512 + dr_embed_extent_start_block * dr_al_blk_siz`.
pub fn resolve_embedded_hfsplus_byte_window(
    mdb: &HfsMasterDirectoryBlockWire,
) -> Result<(u64, u64), MdbFsckError> {
    if mdb.dr_sig_word != HFS_MDB_SIG_WORD {
        return Err(MdbFsckError::InvalidSignature);
    }
    if mdb.dr_embed_sig_word != HFS_PLUS_SIG_WORD && mdb.dr_embed_sig_word != HFSX_SIG_WORD {
        return Err(MdbFsckError::InvalidSignature);
    }
    if mdb.dr_al_blk_siz == 0 || mdb.dr_embed_extent_block_count == 0 {
        return Err(MdbFsckError::InvalidWrapperGeometry);
    }
    let al_blk_siz = mdb.dr_al_blk_siz as u64;
    let base = (mdb.dr_al_bl_st as u64)
        .checked_mul(HFS_SECTOR_SIZE)
        .ok_or(MdbFsckError::Overflow)?;
    let rel_off = (mdb.dr_embed_extent_start_block as u64)
        .checked_mul(al_blk_siz)
        .ok_or(MdbFsckError::Overflow)?;
    let byte_offset = base.checked_add(rel_off).ok_or(MdbFsckError::Overflow)?;
    let byte_len = (mdb.dr_embed_extent_block_count as u64)
        .checked_mul(al_blk_siz)
        .ok_or(MdbFsckError::Overflow)?;
    Ok((byte_offset, byte_len))
}

/// Mount readiness status derived from `HFSPlusVolumeHeader.attributes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountReadiness {
    CleanReadWrite,
    NeedsJournalReplay,
    DirtyRequiresFsck,
}

/// Structural health report produced by `validate_hfsplus_volume_header_512`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsVolumeHealthReport {
    pub signature: u16,
    pub version: u16,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub attributes: u32,
    pub readiness: MountReadiness,
}

fn validate_fork_extents_bounds(fork_80: &[u8], total_blocks: u32) -> Result<(), MdbFsckError> {
    let total = total_blocks as u64;
    for i in 0..8 {
        let off = 16 + i * 8;
        let start = rd_u32_be(fork_80, off) as u64;
        let count = rd_u32_be(fork_80, off + 4) as u64;
        if count == 0 {
            continue;
        }
        let end = start.checked_add(count).ok_or(MdbFsckError::Overflow)?;
        if end > total {
            return Err(MdbFsckError::ExtentOutOfBounds);
        }
    }
    Ok(())
}

/// Validates a 512-byte `HFSPlusVolumeHeader` (sector 2) against `partition_bytes`.
pub fn validate_hfsplus_volume_header_512(
    sector2_512: &[u8],
    partition_bytes: u64,
) -> Result<HfsVolumeHealthReport, MdbFsckError> {
    if sector2_512.len() < VOLUME_HEADER_SIZE {
        return Err(MdbFsckError::Truncated);
    }
    let signature = rd_u16_be(sector2_512, 0);
    let version = rd_u16_be(sector2_512, 2);
    match signature {
        HFS_PLUS_SIG_WORD => {
            if version != HFS_PLUS_VERSION {
                return Err(MdbFsckError::InvalidVersion);
            }
        }
        HFSX_SIG_WORD => {
            if version != HFSX_VERSION {
                return Err(MdbFsckError::InvalidVersion);
            }
        }
        _ => return Err(MdbFsckError::InvalidSignature),
    }

    let attributes = rd_u32_be(sector2_512, 4);
    let block_size = rd_u32_be(sector2_512, 40);
    if block_size < 512 || block_size > HFS_MAX_BLOCK_SIZE || !block_size.is_power_of_two() {
        return Err(MdbFsckError::InvalidBlockSize);
    }
    let total_blocks = rd_u32_be(sector2_512, 44);
    let free_blocks = rd_u32_be(sector2_512, 48);
    if free_blocks > total_blocks {
        return Err(MdbFsckError::InvalidFreeCount);
    }
    let volume_bytes = (total_blocks as u64)
        .checked_mul(block_size as u64)
        .ok_or(MdbFsckError::Overflow)?;
    if volume_bytes > partition_bytes {
        return Err(MdbFsckError::ExceedsPartition);
    }

    // Validate special file fork extent arrays: allocation, extents, catalog, attributes, startup.
    for fork_off in [112usize, 192, 272, 352, 432] {
        validate_fork_extents_bounds(&sector2_512[fork_off..fork_off + 80], total_blocks)?;
    }

    let unmounted = (attributes & HFS_VOL_UNMOUNTED_MASK) != 0;
    let journaled = (attributes & HFS_VOL_JOURNALED_MASK) != 0;
    let inconsistent = (attributes & (HFS_VOL_BOOT_INCONSISTENT_MASK | HFS_VOL_INCONSISTENT_MASK)) != 0;
    let readiness = if inconsistent {
        MountReadiness::DirtyRequiresFsck
    } else if !unmounted && journaled {
        MountReadiness::NeedsJournalReplay
    } else if !unmounted {
        MountReadiness::DirtyRequiresFsck
    } else {
        MountReadiness::CleanReadWrite
    };

    Ok(HfsVolumeHealthReport {
        signature,
        version,
        block_size,
        total_blocks,
        free_blocks,
        attributes,
        readiness,
    })
}
