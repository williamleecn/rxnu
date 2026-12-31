//! Stage M60 (`v11.0.0` GA) & macOS 26.7.3 Zero-Copy Lazy Shared Region Engine —
//! Authoritative Apple XNU `x86_64` `dyld` Shared Region & Multi-Mapping On-Demand
//! Slide v2/v3 Pointer-Chain Rebasing Engine (`0x0000_7FF8_0000_0000`), implementing BSD `#294`
//! (`shared_region_check_np`) and `#536` (`shared_region_map_and_slide_2_np`):
//! - Zero upfront backing-file heap copy (`fds.get_file_page_source`), supporting `947 MiB+` split
//!   `dyld_shared_cache_x86_64` + `.01` caches on `2 GiB` guests without OOM.
//! - `SharedRegionSlidePageSource`: per-page on-`#PF` `vm_shared_region_slide_page_v2` / `v3` / legacy
//!   rebasing directly into `GLOBAL_FILE_PAGE_CACHE` for cross-`CR3` read-only sharing and automatic
//!   `SharedHw { cow_writable: true }` per-process CoW on `VM_PROT_COW` (`__DATA`) writes.
//! - Full `dyld4` (`dyld-1387.2`) ABI support: `dyld_v1  x86_64\0` & `dyld_v1 x86_64h\0` header validation,
//!   `sf_fd == -1` `DynamicRegion` config capture, `__LINKEDIT`-based `sms_slide_start` backing resolution,
//!   and uniform split-cache `region_slide` bounded by `max_slide`.

mod bundle;
mod slide;

pub use self::slide::{
    apply_slide_info_v2, apply_slide_info_v3, ParsedSlideInfo, SharedRegionSlidePageSource,
};

use crate::errno::{BsdResult, Errno};
pub use crate::shared_region_consts::*;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_mach::vm::{FilePageSource, TaskVmSpace, VmProt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheHeaderSummary {
    pub is_haswell_x86_64h: bool,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub uuid: [u8; 16],
}

/// Validates an Apple `dyld_cache_header` (`"dyld_v1  x86_64\0"`, `"dyld_v1 x86_64h\0"`, or legacy
/// `"dyld_v1  x86_64h"`) if the file begins with `"dyld_v1 "`. Rejects malformed or foreign-architecture
/// `dyld_v1` headers with `EINVAL`.
pub fn inspect_dyld_cache_header(file_bytes: &[u8]) -> BsdResult<Option<DyldCacheHeaderSummary>> {
    if file_bytes.len() < 8 || &file_bytes[0..8] != b"dyld_v1 " {
        return Ok(None);
    }
    if file_bytes.len() < DYLD_CACHE_HEADER_MIN_SIZE {
        return Err(Errno::Einval);
    }
    let magic: &[u8; 16] = file_bytes[0..16].try_into().unwrap();
    let is_haswell = if magic == DYLD_CACHE_MAGIC_X86_64H || magic == DYLD_CACHE_MAGIC_X86_64H_NUL {
        true
    } else if magic == DYLD_CACHE_MAGIC_X86_64 {
        false
    } else {
        return Err(Errno::Einval);
    };
    let mapping_offset = u32::from_le_bytes(
        file_bytes[DYLD_CACHE_HEADER_MAPPING_OFFSET_POS..DYLD_CACHE_HEADER_MAPPING_OFFSET_POS + 4]
            .try_into()
            .unwrap(),
    );
    let mapping_count = u32::from_le_bytes(
        file_bytes[DYLD_CACHE_HEADER_MAPPING_COUNT_POS..DYLD_CACHE_HEADER_MAPPING_COUNT_POS + 4]
            .try_into()
            .unwrap(),
    );
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(
        &file_bytes[DYLD_CACHE_HEADER_UUID_POS..DYLD_CACHE_HEADER_UUID_POS + 16],
    );
    Ok(Some(DyldCacheHeaderSummary {
        is_haswell_x86_64h: is_haswell,
        mapping_offset,
        mapping_count,
        uuid,
    }))
}

#[derive(Debug, Default)]
pub struct SharedRegionTelemetry {
    pub check_calls: AtomicU64,
    pub map_calls: AtomicU64,
    pub validated_headers: AtomicU64,
    pub mapped_segments: AtomicU64,
    pub v2_slid_segments: AtomicU64,
    pub v3_slid_segments: AtomicU64,
    pub legacy_slid_segments: AtomicU64,
    pub zero_fill_segments: AtomicU64,
    pub rebased_pointers: AtomicU64,
}

impl SharedRegionTelemetry {
    pub const fn new() -> Self {
        Self {
            check_calls: AtomicU64::new(0),
            map_calls: AtomicU64::new(0),
            validated_headers: AtomicU64::new(0),
            mapped_segments: AtomicU64::new(0),
            v2_slid_segments: AtomicU64::new(0),
            v3_slid_segments: AtomicU64::new(0),
            legacy_slid_segments: AtomicU64::new(0),
            zero_fill_segments: AtomicU64::new(0),
            rebased_pointers: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_check(&self) {
        self.check_calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedFileNp {
    pub sf_fd: i32,
    pub sf_mappings_count: u32,
    pub sf_slide: u32,
}

impl SharedFileNp {
    pub const SIZE: usize = 12;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            sf_fd: i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            sf_mappings_count: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            sf_slide: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedFileMappingSlideNp {
    pub sms_address: u64,
    pub sms_size: u64,
    pub sms_file_offset: u64,
    pub sms_slide_size: u64,
    pub sms_slide_start: u64,
    pub sms_max_prot: i32,
    pub sms_init_prot: i32,
}

impl SharedFileMappingSlideNp {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let u64_at = |o: usize| {
            u64::from_le_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        };
        Ok(Self {
            sms_address: u64_at(0),
            sms_size: u64_at(8),
            sms_file_offset: u64_at(16),
            sms_slide_size: u64_at(24),
            sms_slide_start: u64_at(32),
            sms_max_prot: i32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            sms_init_prot: i32::from_le_bytes([b[44], b[45], b[46], b[47]]),
        })
    }
}

// ---------------------------------------------------------------------------
// Lazy Shared Region Bundle & `SharedRegionState`
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum LazySharedSegmentBacking {
    AnonymousZero,
    File {
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    },
}

#[derive(Clone)]
pub struct LazySharedSegment {
    pub target_va: u64,
    pub size_bytes: usize,
    pub prot: VmProt,
    pub backing: LazySharedSegmentBacking,
}

#[derive(Clone)]
pub struct LazySharedRegionBundle {
    pub lowest_mapped: u64,
    pub primary_slide: u64,
    pub cache_uuid: [u8; 16],
    pub has_header: bool,
    pub segments: Arc<[LazySharedSegment]>,
}

/// Attaches a `LazySharedRegionBundle` into `target_vm` with ZERO upfront physical frame allocations!
/// Already-resident read-only frames in `GLOBAL_FILE_PAGE_CACHE` are shared automatically across `CR3`s,
/// and writable (`VM_PROT_COW`) mappings fault privately per process on first write.
pub fn attach_lazy_shared_region_bundle(
    target_vm: &mut TaskVmSpace,
    bundle: &LazySharedRegionBundle,
) -> BsdResult<()> {
    for seg in bundle.segments.iter() {
        match &seg.backing {
            LazySharedSegmentBacking::AnonymousZero => {
                target_vm
                    .map_mmap_anonymous_lazy(seg.target_va, true, seg.size_bytes, seg.prot)
                    .map_err(Errno::from_kern_return)?;
            }
            LazySharedSegmentBacking::File {
                source,
                file_offset,
                valid_bytes,
            } => {
                target_vm
                    .map_mmap_file_lazy(
                        seg.target_va,
                        true,
                        seg.size_bytes,
                        seg.prot,
                        Arc::clone(source),
                        *file_offset,
                        *valid_bytes,
                    )
                    .map_err(Errno::from_kern_return)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct SharedRegionState {
    pub mapped_start_address: Option<u64>,
    pub slide_bytes: u64,
    pub cache_uuid: [u8; 16],
    pub has_validated_header: bool,
    pub segment_count: u32,
    pub rebased_pointers: u64,
    pub bundle: Option<Arc<LazySharedRegionBundle>>,
    pub disallow_map_with_linking: bool,
}

impl core::fmt::Debug for SharedRegionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedRegionState")
            .field("mapped_start_address", &self.mapped_start_address)
            .field("slide_bytes", &self.slide_bytes)
            .field("has_validated_header", &self.has_validated_header)
            .field("segment_count", &self.segment_count)
            .field("rebased_pointers", &self.rebased_pointers)
            .field("has_bundle", &self.bundle.is_some())
            .field("disallow_map_with_linking", &self.disallow_map_with_linking)
            .finish()
    }
}

impl SharedRegionState {
    pub fn check_np(&self, caller_vm: &mut TaskVmSpace, start_addr_uptr: u64) -> BsdResult<()> {
        let Some(base) = self.mapped_start_address else {
            return Err(Errno::Einval);
        };
        caller_vm
            .write_user_bytes(start_addr_uptr, &base.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(())
    }
}
