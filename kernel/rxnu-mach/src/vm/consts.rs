//! Virtual Memory Layout & Global Page Cache Capacity Constants.

/// User-space dynamic VM allocation base (`8 GiB`, cleanly above 4GiB `__PAGEZERO` and executable segment).
pub const USER_TASK_VM_ALLOC_BASE: u64 = 0x0000_0002_0000_0000;

/// Maximum 4 KiB read-only file pages retained in `GLOBAL_FILE_PAGE_CACHE` (`114,688` pages = `448 MiB`).
pub const MAX_GLOBAL_PAGE_CACHE_FRAMES: usize = 114_688;

/// Maximum permanent immutable read-only 4 KiB physical frames retained in `IMMUTABLE_RO_FRAME_POOL`
/// (`98,304` pages = `384 MiB`) for zero-`BTreeMap` cross-process `PTE_BORROWED_RO` sharing.
pub const MAX_IMMUTABLE_RO_CACHE_FRAMES: usize = 98_304;

/// Base maximum already-cached 4 KiB pages installed eagerly into `TaskVmSpace` during a single
/// `mmap` (`1 MiB`); desktop RAM configurations (>= 2 GiB) dynamically scale up to `1_024` (`4 MiB`).
pub const MAX_EAGER_PREFAULT_CACHED_PAGES: usize = 256;

/// Clustered `#PF` demand-paging read-ahead window (`32` pages = `128 KiB`) for `VmaSource::LazyFile`.
pub const FAULT_READAHEAD_CLUSTER_PAGES: usize = 32;

pub const MAX_OOL_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Lower/upper bounds for `MAP_32BIT` (`0x8000`) allocations strictly below 4 GiB.
pub const USER_TASK_VM_32BIT_BASE: u64 = 0x0000_0000_1000_0000;
pub const USER_TASK_VM_32BIT_LIMIT: u64 = 0x0000_0001_0000_0000;

/// Authentic `xnu-12377.121.6/osfmk/mach/vm_statistics.h` flags.
pub const VM_FLAGS_ANYWHERE: u32 = 0x0000_0001;
pub const VM_FLAGS_PURGABLE: u32 = 0x0000_0002;
pub const VM_FLAGS_PERMANENT: u32 = 0x0000_0080;
pub const VM_FLAGS_TPRO: u32 = 0x0000_1000;
pub const VM_FLAGS_MTE: u32 = 0x0000_2000;
pub const VM_FLAGS_OVERWRITE: u32 = 0x0000_4000;
pub const VM_FLAGS_ALIAS_MASK: u32 = 0xFF00_0000;

/// Authentic `xnu-12377.121.6/bsd/sys/mman.h` `mincore(2)` residency bits.
pub const VM_MINCORE_INCORE: u8 = 0x01;
pub const VM_MINCORE_REFERENCED: u8 = 0x02;
pub const VM_MINCORE_MODIFIED: u8 = 0x04;
pub const VM_MINCORE_PAGED_OUT: u8 = 0x20;
pub const VM_MINCORE_COPIED: u8 = 0x40;
pub const VM_MINCORE_ANONYMOUS: u8 = 0x80;

/// Authentic `xnu-12377.121.6/osfmk/mach/vm_behavior.h` `vm_behavior_t` constants.
pub const VM_BEHAVIOR_DEFAULT: i32 = 0;
pub const VM_BEHAVIOR_RANDOM: i32 = 1;
pub const VM_BEHAVIOR_SEQUENTIAL: i32 = 2;
pub const VM_BEHAVIOR_RSEQNTL: i32 = 3;
pub const VM_BEHAVIOR_WILLNEED: i32 = 4;
pub const VM_BEHAVIOR_DONTNEED: i32 = 5;
pub const VM_BEHAVIOR_FREE: i32 = 6;
pub const VM_BEHAVIOR_ZERO_WIRED_PAGES: i32 = 7;
pub const VM_BEHAVIOR_REUSABLE: i32 = 8;
pub const VM_BEHAVIOR_REUSE: i32 = 9;
pub const VM_BEHAVIOR_CAN_REUSE: i32 = 10;
pub const VM_BEHAVIOR_PAGEOUT: i32 = 11;
pub const VM_BEHAVIOR_ZERO: i32 = 12;
pub const VM_BEHAVIOR_LAST_VALID: i32 = VM_BEHAVIOR_ZERO;
