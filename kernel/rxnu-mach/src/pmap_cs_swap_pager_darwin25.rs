#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `osfmk/vm/{pmap_cs,memory_object,
//! vm_compressor_backing_store_{xnu,internal},vm_analytics_xnu}.h` parity.
//!
//! Pure-safe `#![no_std]` + `alloc` module (`0` unsafe, `0` inline tests).

use alloc::vec;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// osfmk/vm/pmap_cs.h — PPL/TXM Code-Signing Trust Levels & Region Verifier
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PmapCsTrustLevel {
    Untrusted = 0,
    Retired = 1,
    ProfilePreflight = 2,
    CompilationService = 3,
    OopJit = 4,
    LocalSigning = 5,
    ProfileValidated = 6,
    AppStore = 7,
    InMobileAssetTrustCache = 8,
    InLoadedTrustCache = 9,
    InStaticTrustCache = 10,
}

pub const PMAP_CS_LOWEST_ACCEPTABLE_TRUST: PmapCsTrustLevel =
    PmapCsTrustLevel::CompilationService;
pub const PMAP_CS_LOWEST_PLATFORM_BINARY_TRUST: PmapCsTrustLevel =
    PmapCsTrustLevel::InMobileAssetTrustCache;
pub const PMAP_CS_ACCELERATION_BUFFER_MAGIC: u32 = 0x1337;
pub const PMAP_CS_LOCAL_SIGNING_KEY_SIZE: usize = 97;

// Region enforcement flags
pub const PMAP_CS_REGION_JIT_ALLOWED: u32 = 1 << 0;
pub const PMAP_CS_REGION_WX_EXCLUDED: u32 = 1 << 1;
pub const PMAP_CS_REGION_HARDENED: u32 = 1 << 2;
pub const PMAP_CS_REGION_PLATFORM_BINARY: u32 = 1 << 3;
pub const PMAP_CS_REGION_REQUIRE_TRUST_CACHE: u32 = 1 << 4;

// Protection bitflags
pub const VM_PROT_NONE: u8 = 0x00;
pub const VM_PROT_READ: u8 = 0x01;
pub const VM_PROT_WRITE: u8 = 0x02;
pub const VM_PROT_EXECUTE: u8 = 0x04;

/// Errors returned by `pmap_cs` region verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmapCsError {
    OutOfRange,
    MisalignedOffset,
    UntrustedLevel,
    WxViolation,
    JitDenied,
    TrustCacheRequired,
}

/// Verified `pmap_cs` signed region mapping file/page offsets to CodeDirectory SHA-256 slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmapCsRegionEntry {
    pub trust_level: PmapCsTrustLevel,
    pub flags: u32,
    pub page_size: u64,
    pub code_limit: u64,
    pub cd_slot_base: u32,
}

impl PmapCsRegionEntry {
    /// Resolves a byte offset within the signed region to its CodeDirectory SHA-256 slot index.
    pub fn cd_slot_for_offset(&self, offset: u64) -> Result<u32, PmapCsError> {
        if self.page_size == 0 || (offset % self.page_size) != 0 {
            return Err(PmapCsError::MisalignedOffset);
        }
        if offset >= self.code_limit {
            return Err(PmapCsError::OutOfRange);
        }
        let page_idx = (offset / self.page_size) as u32;
        self.cd_slot_base
            .checked_add(page_idx)
            .ok_or(PmapCsError::OutOfRange)
    }

    /// Enforces Darwin 25 `pmap_cs` trust level, W^X exclusion, and JIT policy on `prot`.
    pub fn verify_access(&self, prot: u8) -> Result<(), PmapCsError> {
        let exec = (prot & VM_PROT_EXECUTE) != 0;
        let write = (prot & VM_PROT_WRITE) != 0;
        if exec {
            if self.trust_level < PMAP_CS_LOWEST_ACCEPTABLE_TRUST {
                return Err(PmapCsError::UntrustedLevel);
            }
            if (self.flags & PMAP_CS_REGION_REQUIRE_TRUST_CACHE) != 0
                && self.trust_level < PMAP_CS_LOWEST_PLATFORM_BINARY_TRUST
            {
                return Err(PmapCsError::TrustCacheRequired);
            }
        }
        if write && exec {
            if (self.flags & PMAP_CS_REGION_WX_EXCLUDED) != 0
                || (self.flags & PMAP_CS_REGION_JIT_ALLOWED) == 0
            {
                return Err(PmapCsError::WxViolation);
            }
            if self.trust_level == PmapCsTrustLevel::Untrusted {
                return Err(PmapCsError::JitDenied);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// osfmk/vm/memory_object.h + osfmk/mach/memory_object_types.h
// ---------------------------------------------------------------------------
pub const MEMORY_OBJECT_COPY_NONE: u32 = 0;
pub const MEMORY_OBJECT_COPY_CALL: u32 = 1;
pub const MEMORY_OBJECT_COPY_DELAY: u32 = 2;
pub const MEMORY_OBJECT_COPY_TEMPORARY: u32 = 3;
pub const MEMORY_OBJECT_COPY_SYMMETRIC: u32 = 4;
pub const MEMORY_OBJECT_COPY_INVALID: u32 = 5;
pub const MEMORY_OBJECT_COPY_DELAY_FORK: u32 = 6;

pub const MEMORY_OBJECT_RETURN_NONE: u32 = 0;
pub const MEMORY_OBJECT_RETURN_DIRTY: u32 = 1;
pub const MEMORY_OBJECT_RETURN_ALL: u32 = 2;
pub const MEMORY_OBJECT_RETURN_ANYTHING: u32 = 3;

pub const MEMORY_OBJECT_DATA_FLUSH: u32 = 0x01;
pub const MEMORY_OBJECT_DATA_NO_CHANGE: u32 = 0x02;
pub const MEMORY_OBJECT_DATA_PURGE: u32 = 0x04;
pub const MEMORY_OBJECT_COPY_SYNC: u32 = 0x08;
pub const MEMORY_OBJECT_DATA_SYNC: u32 = 0x10;
pub const MEMORY_OBJECT_DATA_FLUSH_ALL: u32 = 0x40;

/// Simplified cluster paging state for Mach external/default pager transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryObjectClusterState {
    Absent,
    Clean,
    Dirty,
    PagingOut,
    Purged,
}

/// Validates legal pager cluster state transitions under `return_policy` and `lock_flags`.
pub fn validate_cluster_transition(
    from: MemoryObjectClusterState,
    to: MemoryObjectClusterState,
    return_policy: u32,
    lock_flags: u32,
) -> bool {
    if return_policy > MEMORY_OBJECT_RETURN_ANYTHING {
        return false;
    }
    let no_change = (lock_flags & MEMORY_OBJECT_DATA_NO_CHANGE) != 0;
    let purge = (lock_flags & MEMORY_OBJECT_DATA_PURGE) != 0;
    let flush = (lock_flags & (MEMORY_OBJECT_DATA_FLUSH | MEMORY_OBJECT_DATA_FLUSH_ALL)) != 0;

    match (from, to) {
        (a, b) if a == b => true,
        (MemoryObjectClusterState::Absent, MemoryObjectClusterState::Clean) => true,
        (MemoryObjectClusterState::Clean, MemoryObjectClusterState::Dirty) => !no_change,
        (MemoryObjectClusterState::Clean, MemoryObjectClusterState::Purged) => purge,
        (MemoryObjectClusterState::Clean, MemoryObjectClusterState::Absent) => flush || purge,
        (MemoryObjectClusterState::Dirty, MemoryObjectClusterState::PagingOut) => {
            return_policy != MEMORY_OBJECT_RETURN_NONE
        }
        (MemoryObjectClusterState::Dirty, MemoryObjectClusterState::Purged) => purge,
        (MemoryObjectClusterState::PagingOut, MemoryObjectClusterState::Clean) => true,
        (MemoryObjectClusterState::PagingOut, MemoryObjectClusterState::Absent) => flush || purge,
        (MemoryObjectClusterState::Purged, MemoryObjectClusterState::Absent) => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// osfmk/vm/vm_compressor_backing_store_{xnu,internal}.h
// ---------------------------------------------------------------------------
pub const SWAP_FILE_PREFIX: &str = "/private/var/vm/swapfile";
pub const SWAP_FILE_PREFIX_OSX: &str = "/System/Volumes/VM/swapfile";
pub const MIN_SWAP_FILE_SIZE: u64 = 64 * 1024 * 1024;
pub const MAX_SWAP_FILE_SIZE: u64 = 128 * 1024 * 1024;
pub const MIN_SWAP_FILE_SIZE_OSX: u64 = 256 * 1024 * 1024;
pub const MAX_SWAP_FILE_SIZE_OSX: u64 = 1024 * 1024 * 1024;
pub const SWAP_LOW_SPACE_WATERMARK_BYTES: u64 = 32 * 1024 * 1024;

pub const SWAP_SLOT_MASK: u64 = 0x1_FFFF_FFFF; // 33 bits
pub const SWAP_DEVICE_SHIFT: u32 = 33;

/// Packs `(swapfile_index, seg_slot_index)` into a 64-bit XNU swap offset.
#[inline]
pub const fn pack_swap_offset(swapfile_index: u32, seg_slot_index: u64) -> Option<u64> {
    if seg_slot_index > SWAP_SLOT_MASK {
        return None;
    }
    let dev = (swapfile_index as u64) << SWAP_DEVICE_SHIFT;
    if (dev >> SWAP_DEVICE_SHIFT) != (swapfile_index as u64) {
        return None;
    }
    Some(dev | seg_slot_index)
}

/// Unpacks a 64-bit XNU swap offset into `(swapfile_index, seg_slot_index)`.
#[inline]
pub const fn unpack_swap_offset(packed: u64) -> (u32, u64) {
    let swapfile_index = (packed >> SWAP_DEVICE_SHIFT) as u32;
    let seg_slot_index = packed & SWAP_SLOT_MASK;
    (swapfile_index, seg_slot_index)
}

/// Pure-safe free-slot bitmap allocator for a single XNU swapfile.
#[derive(Debug, Clone)]
pub struct SwapFileSlotBitmap {
    words: Vec<u64>,
    total_slots: usize,
    used_slots: usize,
}

impl SwapFileSlotBitmap {
    pub fn new(total_slots: usize) -> Self {
        let num_words = (total_slots + 63) / 64;
        Self {
            words: vec![0u64; num_words],
            total_slots,
            used_slots: 0,
        }
    }

    #[inline]
    pub const fn total_slots(&self) -> usize {
        self.total_slots
    }

    #[inline]
    pub const fn used_slots(&self) -> usize {
        self.used_slots
    }

    #[inline]
    pub const fn free_slots(&self) -> usize {
        self.total_slots.saturating_sub(self.used_slots)
    }

    /// Allocates the lowest free slot index, or `None` when full.
    pub fn alloc_slot(&mut self) -> Option<usize> {
        for (wi, w) in self.words.iter_mut().enumerate() {
            if *w != u64::MAX {
                let bit = (!*w).trailing_zeros() as usize;
                let idx = wi * 64 + bit;
                if idx >= self.total_slots {
                    return None;
                }
                *w |= 1u64 << bit;
                self.used_slots += 1;
                return Some(idx);
            }
        }
        None
    }

    /// Frees a previously allocated slot. Returns `false` if out-of-bounds or already free.
    pub fn free_slot(&mut self, idx: usize) -> bool {
        if idx >= self.total_slots {
            return false;
        }
        let wi = idx / 64;
        let bit = idx % 64;
        let mask = 1u64 << bit;
        if (self.words[wi] & mask) == 0 {
            return false;
        }
        self.words[wi] &= !mask;
        self.used_slots -= 1;
        true
    }
}

// ---------------------------------------------------------------------------
// osfmk/vm/vm_analytics_xnu.h — Daily VM Analytics Telemetry Wire Struct
// ---------------------------------------------------------------------------
pub const VM_ANALYTICS_WIRE_MAGIC: u32 = 0x564D_414E; // "VMAN"
pub const VM_ANALYTICS_WIRE_SIZE: usize = 64;

/// Fixed 64-byte wire representation of Darwin 25 daily VM analytics telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmAnalyticsReportWire {
    pub uptime_secs: u64,
    pub total_swap_bytes: u64,
    pub free_swap_bytes: u64,
    pub compressed_pages: u64,
    pub decompressed_pages: u64,
    pub swapouts: u64,
    pub swapins: u64,
    pub cs_violations: u32,
}

impl VmAnalyticsReportWire {
    pub fn encode(&self) -> [u8; VM_ANALYTICS_WIRE_SIZE] {
        let mut out = [0u8; VM_ANALYTICS_WIRE_SIZE];
        out[0..4].copy_from_slice(&VM_ANALYTICS_WIRE_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&self.cs_violations.to_le_bytes());
        out[8..16].copy_from_slice(&self.uptime_secs.to_le_bytes());
        out[16..24].copy_from_slice(&self.total_swap_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.free_swap_bytes.to_le_bytes());
        out[32..40].copy_from_slice(&self.compressed_pages.to_le_bytes());
        out[40..48].copy_from_slice(&self.decompressed_pages.to_le_bytes());
        out[48..56].copy_from_slice(&self.swapouts.to_le_bytes());
        out[56..64].copy_from_slice(&self.swapins.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != VM_ANALYTICS_WIRE_SIZE {
            return None;
        }
        let r32 = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let r64 = |o: usize| {
            u64::from_le_bytes([
                bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3],
                bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7],
            ])
        };
        if r32(0) != VM_ANALYTICS_WIRE_MAGIC {
            return None;
        }
        Some(Self {
            cs_violations: r32(4),
            uptime_secs: r64(8),
            total_swap_bytes: r64(16),
            free_swap_bytes: r64(24),
            compressed_pages: r64(32),
            decompressed_pages: r64(40),
            swapouts: r64(48),
            swapins: r64(56),
        })
    }
}
