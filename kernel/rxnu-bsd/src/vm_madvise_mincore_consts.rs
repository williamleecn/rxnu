#![forbid(unsafe_code)]

//! Stage M108 (`v20.3.0`) + Wave 22 Phase 132 — Darwin 25 (`xnu-12377.121.6`)
//! `bsd/sys/{mman.h, uio.h, uio_internal.h}` Complete `PROT_*`, `MAP_*`, `MCL_*`, `MS_*`,
//! `MADV_*`, `POSIX_MADV_*`, `MINCORE_*`, and `UIO_*` Constants + `#75 madvise`,
//! `#78 mincore`, `#203 mlock`, `#204 munlock`, and `sysctl kern.vm_madvise_mincore_summary`
//! (`[1, 189]`).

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

// --- `bsd/sys/mman.h`: Protections (`PROT_*`) ---

/// No permissions (`bsd/sys/mman.h`).
pub const PROT_NONE: i32 = 0x00;
/// Pages can be read (`bsd/sys/mman.h`).
pub const PROT_READ: i32 = 0x01;
/// Pages can be written (`bsd/sys/mman.h`).
pub const PROT_WRITE: i32 = 0x02;
/// Pages can be executed (`bsd/sys/mman.h`).
pub const PROT_EXEC: i32 = 0x04;

// --- `bsd/sys/mman.h`: Sharing Types, Mapping Types & Flags (`MAP_*`) ---

/// Share changes (`bsd/sys/mman.h`).
pub const MAP_SHARED: i32 = 0x0001;
/// Changes are private (`bsd/sys/mman.h`).
pub const MAP_PRIVATE: i32 = 0x0002;
/// Obsolete alias for `MAP_PRIVATE` (`bsd/sys/mman.h`).
pub const MAP_COPY: i32 = MAP_PRIVATE;
/// Interpret `addr` exactly (`bsd/sys/mman.h`).
pub const MAP_FIXED: i32 = 0x0010;
/// Sun: rename private pages to file (`bsd/sys/mman.h`).
pub const MAP_RENAME: i32 = 0x0020;
/// Sun: don't reserve needed swap area (`bsd/sys/mman.h`).
pub const MAP_NORESERVE: i32 = 0x0040;
/// Previously unimplemented `MAP_INHERIT` (`bsd/sys/mman.h`).
pub const MAP_RESERVED0080: i32 = 0x0080;
/// For `MAP_FILE`, don't change file size (`bsd/sys/mman.h`).
pub const MAP_NOEXTEND: i32 = 0x0100;
/// Region may contain semaphores (`bsd/sys/mman.h`).
pub const MAP_HASSEMAPHORE: i32 = 0x0200;
/// Don't cache pages for this mapping (`bsd/sys/mman.h`).
pub const MAP_NOCACHE: i32 = 0x0400;
/// Allocate a region that will be used for JIT purposes (`bsd/sys/mman.h`).
pub const MAP_JIT: i32 = 0x0800;
/// Map from file (default) (`bsd/sys/mman.h`).
pub const MAP_FILE: i32 = 0x0000;
/// Allocated from memory, swap space (`bsd/sys/mman.h`).
pub const MAP_ANON: i32 = 0x1000;
/// POSIX alias for `MAP_ANON` (`bsd/sys/mman.h`).
pub const MAP_ANONYMOUS: i32 = MAP_ANON;
/// No code-signing failures (`bsd/sys/mman.h`).
pub const MAP_RESILIENT_CODESIGN: i32 = 0x2000;
/// No backing-store failures (`bsd/sys/mman.h`).
pub const MAP_RESILIENT_MEDIA: i32 = 0x4000;
/// Return virtual addresses `< 4 GiB` only (`bsd/sys/mman.h`).
pub const MAP_32BIT: i32 = 0x8000;
/// Allow execute in translated processes (`bsd/sys/mman.h`).
pub const MAP_TRANSLATED_ALLOW_EXECUTE: i32 = 0x20000;
/// UNIX03 compliance (`bsd/sys/mman.h`).
pub const MAP_UNIX03: i32 = 0x40000;
/// Allocate a region that will be protected by TPRO (`bsd/sys/mman.h`).
pub const MAP_TPRO: i32 = 0x80000;
/// Error return sentinel from `mmap()`: `((void *)-1)` (`bsd/sys/mman.h`).
pub const MAP_FAILED_U64: u64 = u64::MAX;

// --- `bsd/sys/mman.h`: Process Memory Locking (`MCL_*`) ---

/// Lock only current memory (`bsd/sys/mman.h`).
pub const MCL_CURRENT: i32 = 0x0001;
/// Lock all future memory as well (`bsd/sys/mman.h`).
pub const MCL_FUTURE: i32 = 0x0002;

// --- `bsd/sys/mman.h`: `msync()` Flags (`MS_*`) ---

/// Return immediately (`bsd/sys/mman.h`).
pub const MS_ASYNC: i32 = 0x0001;
/// Invalidate all cached data (`bsd/sys/mman.h`).
pub const MS_INVALIDATE: i32 = 0x0002;
/// Invalidate pages, leave mapped (`bsd/sys/mman.h`).
pub const MS_KILLPAGES: i32 = 0x0004;
/// Deactivate pages, leave mapped (`bsd/sys/mman.h`).
pub const MS_DEACTIVATE: i32 = 0x0008;
/// `msync()` synchronously (`bsd/sys/mman.h`).
pub const MS_SYNC: i32 = 0x0010;

// --- `bsd/sys/mman.h`: `posix_madvise()` Advice (`POSIX_MADV_*`) ---

/// No further special treatment (`bsd/sys/mman.h`).
pub const POSIX_MADV_NORMAL: i32 = 0;
/// Expect random page refs (`bsd/sys/mman.h`).
pub const POSIX_MADV_RANDOM: i32 = 1;
/// Expect sequential page refs (`bsd/sys/mman.h`).
pub const POSIX_MADV_SEQUENTIAL: i32 = 2;
/// Will need these pages (`bsd/sys/mman.h`).
pub const POSIX_MADV_WILLNEED: i32 = 3;
/// Don't need these pages (`bsd/sys/mman.h`).
pub const POSIX_MADV_DONTNEED: i32 = 4;

// --- `bsd/sys/mman.h`: `madvise()` Advice (`MADV_*`, `0..=11` in Darwin 25) ---

/// No further special treatment (`bsd/sys/mman.h`).
pub const MADV_NORMAL: i32 = POSIX_MADV_NORMAL;
/// Expect random page references (`bsd/sys/mman.h`).
pub const MADV_RANDOM: i32 = POSIX_MADV_RANDOM;
/// Expect sequential page references (`bsd/sys/mman.h`).
pub const MADV_SEQUENTIAL: i32 = POSIX_MADV_SEQUENTIAL;
/// Will need these pages soon (`bsd/sys/mman.h`).
pub const MADV_WILLNEED: i32 = POSIX_MADV_WILLNEED;
/// Do not need these pages (`bsd/sys/mman.h`).
pub const MADV_DONTNEED: i32 = POSIX_MADV_DONTNEED;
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

// --- `bsd/sys/mman.h`: `mincore()` Return Bits (`MINCORE_*`) ---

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

// --- `bsd/sys/uio.h` & `bsd/sys/uio_internal.h`: Scatter-Gather I/O (`UIO_*`) ---

/// Maximum number of `iovec` entries per call (`bsd/sys/uio.h`).
pub const UIO_MAXIOV: usize = 1024;
/// Stack-allocated `iovec` threshold before heap allocation (`bsd/sys/uio.h`).
pub const UIO_SMALLIOV: usize = 8;

/// Data moves into `iovec(s)` associated with `uio_t` (`enum uio_rw`, `bsd/sys/uio.h`).
pub const UIO_READ: i32 = 0;
/// Data moves out of `iovec(s)` associated with `uio_t` (`enum uio_rw`, `bsd/sys/uio.h`).
pub const UIO_WRITE: i32 = 1;

/// Kernel address is virtual, to/from user virtual (`enum uio_seg`, `bsd/sys/uio.h`).
pub const UIO_USERSPACE: i32 = 0;
/// User instruction space (`bsd/sys/uio_internal.h`).
pub const UIO_USERISPACE: i32 = 1;
/// Kernel address is virtual, to/from system virtual (`enum uio_seg`, `bsd/sys/uio.h`).
pub const UIO_SYSSPACE: i32 = 2;
/// User physical space (`bsd/sys/uio_internal.h`).
pub const UIO_PHYS_USERSPACE: i32 = 3;
/// System physical space (`bsd/sys/uio_internal.h`).
pub const UIO_PHYS_SYSSPACE: i32 = 4;
/// User 32-bit virtual address space (`enum uio_seg`, `bsd/sys/uio.h`).
pub const UIO_USERSPACE32: i32 = 5;
/// User 32-bit instruction space (`bsd/sys/uio_internal.h`).
pub const UIO_USERISPACE32: i32 = 6;
/// User 32-bit physical space (`bsd/sys/uio_internal.h`).
pub const UIO_PHYS_USERSPACE32: i32 = 7;
/// User 64-bit virtual address space (`enum uio_seg`, `bsd/sys/uio.h`).
pub const UIO_USERSPACE64: i32 = 8;
/// User 64-bit instruction space (`bsd/sys/uio_internal.h`).
pub const UIO_USERISPACE64: i32 = 9;
/// User 64-bit physical space (`bsd/sys/uio_internal.h`).
pub const UIO_PHYS_USERSPACE64: i32 = 10;
/// Deprecated 32-bit system virtual space (`enum uio_seg`, `bsd/sys/uio.h`).
pub const UIO_SYSSPACE32: i32 = 11;
