#![forbid(unsafe_code)]

//! Stage M108 (`v20.3.0`) — Darwin XNU `#75 madvise`, `#78 mincore` (`MINCORE_*` Byte Vector),
//! `#203 mlock`, and `#204 munlock` Fine-Grained VMA Page Residency Engine Constants
//! (`xnu/bsd/sys/mman.h`) + `sysctl kern.vm_madvise_mincore_summary` (`[1, 189]`).

/// Darwin BSD syscall `#75 madvise(void *addr, size_t len, int advice)`.
pub const SYS_MADVISE: u32 = 75;
/// Darwin BSD syscall `#78 mincore(const void *addr, size_t len, char *vec)`.
pub const SYS_MINCORE: u32 = 78;
/// Darwin BSD syscall `#203 mlock(const void *addr, size_t len)`.
pub const SYS_MLOCK: u32 = 203;
/// Darwin BSD syscall `#204 munlock(const void *addr, size_t len)`.
pub const SYS_MUNLOCK: u32 = 204;

/// `CTL_KERN` (`1`) leaf OID for `kern.vm_madvise_mincore_summary` (`[1, 189]`).
pub const KERN_VM_MADVISE_MINCORE_SUMMARY_OID: i32 = 189;

/// Canonical 4 KiB Darwin `x86_64` virtual memory page size in bytes.
pub const VM_ADV_PAGE_SIZE: u64 = 4096;
/// Canonical 4 KiB page offset alignment mask (`VM_ADV_PAGE_SIZE - 1`).
pub const VM_ADV_PAGE_MASK: u64 = VM_ADV_PAGE_SIZE - 1;
/// Canonical 4 KiB page size as `usize` for zero-page buffer materialization.
pub const VM_ADV_PAGE_BYTES: usize = 4096;
/// Single-byte residency probe width used during non-destructive `mincore` inspection.
pub const VM_ADV_PROBE_BYTES: usize = 1;
/// Canonical `x86_64` user virtual address upper bound (`128 TiB`).
pub const VM_ADV_USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
/// Maximum pages inspected or advised in a single `#78 mincore` / `#75 madvise` call (`1 GiB`).
pub const VM_MINCORE_MAX_PAGES: usize = 262_144;
/// Default per-process lockable page ceiling (`16,384` 4 KiB pages = `64 MiB`) when `RLIMIT_MEMLOCK` is infinite.
pub const DEFAULT_RANGE_MLOCK_MAX_PAGES: u64 = 16384;
/// Per-process sparse page-metadata cap (`256 MiB` of 4 KiB tracked pages) bounding kernel heap usage.
pub const VM_ADV_MAX_TRACKED_PAGES_PER_PROC: usize = 65536;

/// No further special treatment (`bsd/sys/mman.h`).
pub const MADV_NORMAL: i32 = 0;
/// Expect random page references (`bsd/sys/mman.h`).
pub const MADV_RANDOM: i32 = 1;
/// Expect sequential page references (`bsd/sys/mman.h`).
pub const MADV_SEQUENTIAL: i32 = 2;
/// Will need these pages soon (`bsd/sys/mman.h`).
pub const MADV_WILLNEED: i32 = 3;
/// Do not need these pages (`bsd/sys/mman.h`).
pub const MADV_DONTNEED: i32 = 4;
/// Pages may be discarded without writeback (`bsd/sys/mman.h`).
pub const MADV_FREE: i32 = 5;
/// Zero wired pages prior to unwiring (`bsd/sys/mman.h`).
pub const MADV_ZERO_WIRED_PAGES: i32 = 6;
/// Mark pages reusable for Darwin `libmalloc` magazine reclamation (`bsd/sys/mman.h`).
pub const MADV_FREE_REUSABLE: i32 = 7;
/// Reclaim previously `MADV_FREE_REUSABLE` pages for active modification (`bsd/sys/mman.h`).
pub const MADV_FREE_REUSE: i32 = 8;
/// Query/assert whether a range can be marked reusable (`bsd/sys/mman.h`).
pub const MADV_CAN_REUSE: i32 = 9;
/// Eagerly page out range unless wired/locked (`bsd/sys/mman.h`).
pub const MADV_PAGEOUT: i32 = 10;
/// Zero-fill mapped writable pages in range (`bsd/sys/mman.h`).
pub const MADV_ZERO: i32 = 11;

/// Page is currently resident in physical memory (`bsd/sys/mman.h`).
pub const MINCORE_INCORE: u8 = 0x01;
/// Page has been referenced by this task (`bsd/sys/mman.h`).
pub const MINCORE_REFERENCED: u8 = 0x02;
/// Page has been modified by this task (`bsd/sys/mman.h`).
pub const MINCORE_MODIFIED: u8 = 0x04;
/// Page has been referenced by another mapping (`bsd/sys/mman.h`).
pub const MINCORE_REFERENCED_OTHER: u8 = 0x08;
/// Page has been modified by another mapping (`bsd/sys/mman.h`).
pub const MINCORE_MODIFIED_OTHER: u8 = 0x10;
/// Page has been paged out to backing store (`bsd/sys/mman.h`).
pub const MINCORE_PAGED_OUT: u8 = 0x20;
/// Page has undergone Copy-on-Write (`CoW`) duplication (`bsd/sys/mman.h`).
pub const MINCORE_COPIED: u8 = 0x40;
/// Page belongs to an anonymous memory object (`bsd/sys/mman.h`).
pub const MINCORE_ANONYMOUS: u8 = 0x80;
