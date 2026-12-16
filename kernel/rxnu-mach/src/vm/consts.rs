//! Virtual Memory Layout & Global Page Cache Capacity Constants.

/// User-space dynamic VM allocation base (`8 GiB`, cleanly above 4GiB `__PAGEZERO` and executable segment).
pub const USER_TASK_VM_ALLOC_BASE: u64 = 0x0000_0002_0000_0000;

/// Maximum 4 KiB read-only file pages retained in `GLOBAL_FILE_PAGE_CACHE` (`65,536` pages = `256 MiB`).
pub const MAX_GLOBAL_PAGE_CACHE_FRAMES: usize = 65_536;

/// Maximum already-cached 4 KiB pages installed eagerly into `TaskVmSpace` during a single `mmap` (`128 KiB`).
pub const MAX_EAGER_PREFAULT_CACHED_PAGES: usize = 32;

/// Clustered `#PF` demand-paging read-ahead window (`16` pages = `64 KiB`) for `VmaSource::LazyFile`.
pub const FAULT_READAHEAD_CLUSTER_PAGES: usize = 16;

pub const MAX_OOL_INPUT_BYTES: usize = 16 * 1024 * 1024;
