#![forbid(unsafe_code)]

//! Apple APFS Container Reaper (`nx_reaper_phys_t`), EFI Jumpstart (`nx_efi_jumpstart_t`),
//! and Fusion Drive Writeback Cache / Middle-Tree (`fusion_wbc_phys_t`, `fusion_mt_*`)
//! wire specifications and validators.

use alloc::vec::Vec;

use crate::btree_pack::fletcher64_apfs;
pub use crate::consts::{
    APFS_BLOCK_SIZE, NRL_INDEX_INVALID, NR_BHM_FLAG, NR_CONTINUE, NX_EFI_JUMPSTART_MAGIC,
    NX_EFI_JUMPSTART_VERSION,
};

/// Raw object type for Container Reaper (`OBJECT_TYPE_NX_REAPER = 0x11`).
pub const OBJECT_TYPE_NX_REAPER: u32 = 0x0000_0011;

/// Raw object type for EFI Jumpstart (`OBJECT_TYPE_EFI_JUMPSTART = 0x14`).
pub const OBJECT_TYPE_EFI_JUMPSTART: u32 = 0x0000_0014;

/// Raw object type for Fusion Middle Tree (`OBJECT_TYPE_FUSION_MIDDLE_TREE = 0x15`).
pub const OBJECT_TYPE_FUSION_MIDDLE_TREE: u32 = 0x0000_0015;

/// Raw object type for Fusion Writeback Cache (`OBJECT_TYPE_FUSION_WBC = 0x16`).
pub const OBJECT_TYPE_FUSION_WBC: u32 = 0x0000_0016;

/// Reaper list entry flags (`nrle_flags`).
pub const NRLE_VALID: u32 = 0x0000_0001;
pub const NRLE_REAP_ID_RECORD: u32 = 0x0000_0002;
pub const NRLE_CALL: u32 = 0x0000_0004;
pub const NRLE_COMPLETION: u32 = 0x0000_0008;
pub const NRLE_CLEANUP: u32 = 0x0000_0010;

/// APFS reaping phase progression constants.
pub const APFS_REAP_PHASE_START: u32 = 1;
pub const APFS_REAP_PHASE_PROGRESS: u32 = 2;
pub const APFS_REAP_PHASE_CLEANUP: u32 = 3;
pub const APFS_REAP_PHASE_DONE: u32 = 4;

/// High-bit address marker selecting the Fusion Tier-2 (HDD) backing device.
pub const FUSION_TIER2_DEVICE_BYTE_ADDR: u64 = 0x4000_0000_0000_0000;

/// Fusion middle-tree value flags.
pub const FUSION_MT_DIRTY: u32 = 0x0000_0001;
pub const FUSION_MT_TENANT: u32 = 0x0000_0002;

/// Wire size of `prange_t` (`ApfsPrangeWire`, `16` bytes LE).
pub const APFS_PRANGE_WIRE_SIZE: usize = 16;

/// Fixed header size of `nx_efi_jumpstart_t` before `extents` (`64` bytes LE).
pub const NX_EFI_JUMPSTART_HDR_SIZE: usize = 64;

/// Wire size of `nx_reaper_phys_t` fixed header (`112` bytes LE).
pub const NX_REAPER_PHYS_WIRE_SIZE: usize = 112;

/// Wire size of `fusion_wbc_phys_t` (`80` bytes LE).
pub const FUSION_WBC_PHYS_WIRE_SIZE: usize = 80;

/// Wire size of a combined Fusion middle-tree key/value record (`32` bytes LE).
pub const FUSION_MT_RECORD_WIRE_SIZE: usize = 32;

/// Errors returned by APFS Reaper / EFI Jumpstart / Fusion codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaperEfiFusionError {
    /// Input buffer is shorter than the required wire structure size.
    Truncated,
    /// Magic or format version did not match the APFS specification.
    InvalidMagic,
    /// Fletcher-64 object checksum verification failed.
    BadChecksum,
    /// EFI Jumpstart extents do not cover `efi_file_len` bytes.
    InsufficientExtents,
    /// Integer overflow while computing byte ranges.
    Overflow,
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Physical block range (`prange_t`, 16 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsPrangeWire {
    pub start_paddr: u64,
    pub block_count: u64,
}

impl ApfsPrangeWire {
    pub fn encode_le(&self) -> [u8; APFS_PRANGE_WIRE_SIZE] {
        let mut out = [0u8; APFS_PRANGE_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.start_paddr.to_le_bytes());
        out[8..16].copy_from_slice(&self.block_count.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, ReaperEfiFusionError> {
        if buf.len() < APFS_PRANGE_WIRE_SIZE {
            return Err(ReaperEfiFusionError::Truncated);
        }
        Ok(Self {
            start_paddr: rd_u64_le(buf, 0),
            block_count: rd_u64_le(buf, 8),
        })
    }
}

/// On-disk `nx_efi_jumpstart_t` header (64 bytes) plus variable `extents` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NxEfiJumpstartWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub magic: u32,
    pub version: u32,
    pub efi_file_len: u32,
    pub reserved: [u8; 16],
    pub extents: Vec<ApfsPrangeWire>,
}

impl NxEfiJumpstartWire {
    /// Encodes and signs with APFS Fletcher-64 checksum over `[8..]`.
    pub fn encode_signed_le(&self) -> Vec<u8> {
        let total_len = NX_EFI_JUMPSTART_HDR_SIZE + self.extents.len() * APFS_PRANGE_WIRE_SIZE;
        let mut out = Vec::with_capacity(total_len);
        out.resize(total_len, 0);
        out[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        out[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        out[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        out[32..36].copy_from_slice(&self.magic.to_le_bytes());
        out[36..40].copy_from_slice(&self.version.to_le_bytes());
        out[40..44].copy_from_slice(&self.efi_file_len.to_le_bytes());
        out[44..48].copy_from_slice(&(self.extents.len() as u32).to_le_bytes());
        out[48..64].copy_from_slice(&self.reserved);
        for (i, ext) in self.extents.iter().enumerate() {
            let off = NX_EFI_JUMPSTART_HDR_SIZE + i * APFS_PRANGE_WIRE_SIZE;
            out[off..off + APFS_PRANGE_WIRE_SIZE].copy_from_slice(&ext.encode_le());
        }
        let cksum = fletcher64_apfs(&out[8..]);
        out[0..8].copy_from_slice(&cksum.to_le_bytes());
        out
    }

    /// Decodes `nx_efi_jumpstart_t`, verifying magic, version, and Fletcher-64 checksum.
    pub fn decode_verified_le(buf: &[u8]) -> Result<Self, ReaperEfiFusionError> {
        if buf.len() < NX_EFI_JUMPSTART_HDR_SIZE {
            return Err(ReaperEfiFusionError::Truncated);
        }
        let magic = rd_u32_le(buf, 32);
        let version = rd_u32_le(buf, 36);
        if magic != NX_EFI_JUMPSTART_MAGIC || version != NX_EFI_JUMPSTART_VERSION {
            return Err(ReaperEfiFusionError::InvalidMagic);
        }
        let num_extents = rd_u32_le(buf, 44) as usize;
        let total_len = num_extents
            .checked_mul(APFS_PRANGE_WIRE_SIZE)
            .and_then(|n| n.checked_add(NX_EFI_JUMPSTART_HDR_SIZE))
            .ok_or(ReaperEfiFusionError::Overflow)?;
        if buf.len() < total_len {
            return Err(ReaperEfiFusionError::Truncated);
        }
        if rd_u64_le(buf, 0) != fletcher64_apfs(&buf[8..total_len]) {
            return Err(ReaperEfiFusionError::BadChecksum);
        }
        let mut reserved = [0u8; 16];
        reserved.copy_from_slice(&buf[48..64]);
        let mut extents = Vec::with_capacity(num_extents);
        for i in 0..num_extents {
            let off = NX_EFI_JUMPSTART_HDR_SIZE + i * APFS_PRANGE_WIRE_SIZE;
            extents.push(ApfsPrangeWire::decode_le(&buf[off..off + APFS_PRANGE_WIRE_SIZE])?);
        }
        Ok(Self {
            o_oid: rd_u64_le(buf, 8),
            o_xid: rd_u64_le(buf, 16),
            o_type: rd_u32_le(buf, 24),
            o_subtype: rd_u32_le(buf, 28),
            magic,
            version,
            efi_file_len: rd_u32_le(buf, 40),
            reserved,
            extents,
        })
    }

    /// Computes `(phys_byte_offset, byte_len)` slices covering exact `efi_file_len` bytes.
    pub fn reassembly_plan(&self, block_size: u64) -> Result<Vec<(u64, u64)>, ReaperEfiFusionError> {
        let mut remaining = self.efi_file_len as u64;
        let mut plan = Vec::with_capacity(self.extents.len());
        for ext in &self.extents {
            if remaining == 0 {
                break;
            }
            let phys_off = ext
                .start_paddr
                .checked_mul(block_size)
                .ok_or(ReaperEfiFusionError::Overflow)?;
            let ext_bytes = ext
                .block_count
                .checked_mul(block_size)
                .ok_or(ReaperEfiFusionError::Overflow)?;
            let take = ext_bytes.min(remaining);
            if take > 0 {
                plan.push((phys_off, take));
                remaining -= take;
            }
        }
        if remaining > 0 {
            return Err(ReaperEfiFusionError::InsufficientExtents);
        }
        Ok(plan)
    }
}

/// On-disk `nx_reaper_phys_t` header (`112` bytes LE including `obj_phys_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NxReaperPhysWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub nr_next_reap_id: u64,
    pub nr_completed_id: u64,
    pub nr_head: u64,
    pub nr_tail: u64,
    pub nr_flags: u32,
    pub nr_rlcount: u32,
    pub nr_type: u32,
    pub nr_size: u32,
    pub nr_fs_oid: u64,
    pub nr_oid: u64,
    pub nr_xid: u64,
    pub nr_nrle_flags: u32,
    pub nr_state_buffer_size: u32,
}

impl NxReaperPhysWire {
    pub fn encode_signed_le(&self) -> [u8; NX_REAPER_PHYS_WIRE_SIZE] {
        let mut out = [0u8; NX_REAPER_PHYS_WIRE_SIZE];
        out[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        out[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        out[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        out[32..40].copy_from_slice(&self.nr_next_reap_id.to_le_bytes());
        out[40..48].copy_from_slice(&self.nr_completed_id.to_le_bytes());
        out[48..56].copy_from_slice(&self.nr_head.to_le_bytes());
        out[56..64].copy_from_slice(&self.nr_tail.to_le_bytes());
        out[64..68].copy_from_slice(&self.nr_flags.to_le_bytes());
        out[68..72].copy_from_slice(&self.nr_rlcount.to_le_bytes());
        out[72..76].copy_from_slice(&self.nr_type.to_le_bytes());
        out[76..80].copy_from_slice(&self.nr_size.to_le_bytes());
        out[80..88].copy_from_slice(&self.nr_fs_oid.to_le_bytes());
        out[88..96].copy_from_slice(&self.nr_oid.to_le_bytes());
        out[96..104].copy_from_slice(&self.nr_xid.to_le_bytes());
        out[104..108].copy_from_slice(&self.nr_nrle_flags.to_le_bytes());
        out[108..112].copy_from_slice(&self.nr_state_buffer_size.to_le_bytes());
        let cksum = fletcher64_apfs(&out[8..]);
        out[0..8].copy_from_slice(&cksum.to_le_bytes());
        out
    }

    pub fn verify_checksum(buf: &[u8]) -> bool {
        buf.len() >= NX_REAPER_PHYS_WIRE_SIZE
            && rd_u64_le(buf, 0) == fletcher64_apfs(&buf[8..NX_REAPER_PHYS_WIRE_SIZE])
    }

    pub fn decode_verified_le(buf: &[u8]) -> Result<Self, ReaperEfiFusionError> {
        if buf.len() < NX_REAPER_PHYS_WIRE_SIZE {
            return Err(ReaperEfiFusionError::Truncated);
        }
        if !Self::verify_checksum(buf) {
            return Err(ReaperEfiFusionError::BadChecksum);
        }
        Ok(Self {
            o_oid: rd_u64_le(buf, 8),
            o_xid: rd_u64_le(buf, 16),
            o_type: rd_u32_le(buf, 24),
            o_subtype: rd_u32_le(buf, 28),
            nr_next_reap_id: rd_u64_le(buf, 32),
            nr_completed_id: rd_u64_le(buf, 40),
            nr_head: rd_u64_le(buf, 48),
            nr_tail: rd_u64_le(buf, 56),
            nr_flags: rd_u32_le(buf, 64),
            nr_rlcount: rd_u32_le(buf, 68),
            nr_type: rd_u32_le(buf, 72),
            nr_size: rd_u32_le(buf, 76),
            nr_fs_oid: rd_u64_le(buf, 80),
            nr_oid: rd_u64_le(buf, 88),
            nr_xid: rd_u64_le(buf, 96),
            nr_nrle_flags: rd_u32_le(buf, 104),
            nr_state_buffer_size: rd_u32_le(buf, 108),
        })
    }
}

/// Backing device tier classification for a Fusion Drive address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FusionTier {
    MainSsd,
    Tier2Hdd,
}

/// Classifies a Fusion physical address into SSD (`MainSsd`) vs HDD (`Tier2Hdd`).
#[inline]
pub const fn classify_fusion_paddr(paddr: u64) -> FusionTier {
    if (paddr & FUSION_TIER2_DEVICE_BYTE_ADDR) != 0 {
        FusionTier::Tier2Hdd
    } else {
        FusionTier::MainSsd
    }
}

/// On-disk `fusion_wbc_phys_t` (`80` bytes LE including `obj_phys_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FusionWbcPhysWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub fwp_version: u64,
    pub fwp_list_head_oid: u64,
    pub fwp_list_tail_oid: u64,
    pub fwp_stable_head_offset: u64,
    pub fwp_stable_tail_offset: u64,
    pub fwp_list_blocks_count: u32,
    pub fwp_reserved: u32,
}

impl FusionWbcPhysWire {
    pub fn encode_signed_le(&self) -> [u8; FUSION_WBC_PHYS_WIRE_SIZE] {
        let mut out = [0u8; FUSION_WBC_PHYS_WIRE_SIZE];
        out[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        out[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        out[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        out[32..40].copy_from_slice(&self.fwp_version.to_le_bytes());
        out[40..48].copy_from_slice(&self.fwp_list_head_oid.to_le_bytes());
        out[48..56].copy_from_slice(&self.fwp_list_tail_oid.to_le_bytes());
        out[56..64].copy_from_slice(&self.fwp_stable_head_offset.to_le_bytes());
        out[64..72].copy_from_slice(&self.fwp_stable_tail_offset.to_le_bytes());
        out[72..76].copy_from_slice(&self.fwp_list_blocks_count.to_le_bytes());
        out[76..80].copy_from_slice(&self.fwp_reserved.to_le_bytes());
        let cksum = fletcher64_apfs(&out[8..]);
        out[0..8].copy_from_slice(&cksum.to_le_bytes());
        out
    }

    pub fn verify_checksum(buf: &[u8]) -> bool {
        buf.len() >= FUSION_WBC_PHYS_WIRE_SIZE
            && rd_u64_le(buf, 0) == fletcher64_apfs(&buf[8..FUSION_WBC_PHYS_WIRE_SIZE])
    }

    pub fn decode_verified_le(buf: &[u8]) -> Result<Self, ReaperEfiFusionError> {
        if buf.len() < FUSION_WBC_PHYS_WIRE_SIZE {
            return Err(ReaperEfiFusionError::Truncated);
        }
        if !Self::verify_checksum(buf) {
            return Err(ReaperEfiFusionError::BadChecksum);
        }
        Ok(Self {
            o_oid: rd_u64_le(buf, 8),
            o_xid: rd_u64_le(buf, 16),
            o_type: rd_u32_le(buf, 24),
            o_subtype: rd_u32_le(buf, 28),
            fwp_version: rd_u64_le(buf, 32),
            fwp_list_head_oid: rd_u64_le(buf, 40),
            fwp_list_tail_oid: rd_u64_le(buf, 48),
            fwp_stable_head_offset: rd_u64_le(buf, 56),
            fwp_stable_tail_offset: rd_u64_le(buf, 64),
            fwp_list_blocks_count: rd_u32_le(buf, 72),
            fwp_reserved: rd_u32_le(buf, 76),
        })
    }
}

/// Combined Fusion middle-tree key/value record (`fusion_mt_key_t` + `fusion_mt_val_t`, 32 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FusionMtRecordWire {
    pub key_paddr: u64,
    pub key_length: u32,
    pub key_pad: u32,
    pub val_lba: u64,
    pub val_length: u32,
    pub val_flags: u32,
}

impl FusionMtRecordWire {
    pub fn encode_le(&self) -> [u8; FUSION_MT_RECORD_WIRE_SIZE] {
        let mut out = [0u8; FUSION_MT_RECORD_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.key_paddr.to_le_bytes());
        out[8..12].copy_from_slice(&self.key_length.to_le_bytes());
        out[12..16].copy_from_slice(&self.key_pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.val_lba.to_le_bytes());
        out[24..28].copy_from_slice(&self.val_length.to_le_bytes());
        out[28..32].copy_from_slice(&self.val_flags.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, ReaperEfiFusionError> {
        if buf.len() < FUSION_MT_RECORD_WIRE_SIZE {
            return Err(ReaperEfiFusionError::Truncated);
        }
        Ok(Self {
            key_paddr: rd_u64_le(buf, 0),
            key_length: rd_u32_le(buf, 8),
            key_pad: rd_u32_le(buf, 12),
            val_lba: rd_u64_le(buf, 16),
            val_length: rd_u32_le(buf, 24),
            val_flags: rd_u32_le(buf, 28),
        })
    }
}
