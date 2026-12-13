#![forbid(unsafe_code)]

//! Stage M100 (`v19.0.0` Centennial Milestone GA) — Darwin `#360 bsdthread_create` &
//! `#361 bsdthread_terminate` Kernel-Allocated Stack + `_opaque_pthread_t` Lifecycle,
//! `#537 pivot_root` Container Rootfs Isolation & Rollback, and
//! `sysctl kern.rxnu_centennial_summary` (`[1, 181]`) Constants.

/// Darwin BSD syscall `#360 bsdthread_create(func, func_arg, stack, pthread, flags)`.
pub const SYS_BSDTHREAD_CREATE_NUM: u32 = 360;

/// Darwin BSD syscall `#361 bsdthread_terminate(freeaddr, freesize, kport, joinsem)`.
pub const SYS_BSDTHREAD_TERMINATE_NUM: u32 = 361;

/// Darwin/RXNU BSD syscall `#537 pivot_root(const char *new_rootfs, const char *old_rootfs)`.
pub const SYS_PIVOT_ROOT_NUM: u32 = 537;

/// `CTL_KERN` leaf OID for `sysctl kern.rxnu_centennial_summary` (`[1, 181]`).
pub const KERN_RXNU_CENTENNIAL_SUMMARY_OID: i32 = 181;
pub const CTL_KERN_RXNU_CENTENNIAL_SUMMARY: i32 = KERN_RXNU_CENTENNIAL_SUMMARY_OID;

/// Total completed architectural milestones in the RXNU v19.0.0 Centennial GA release (`100`).
pub const RXNU_CENTENNIAL_MILESTONE_COUNT: u32 = 100;

/// Darwin `libpthread` start flag (`xnu/bsd/sys/pthread_shims.h`): caller supplies custom stack/pthread.
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;

/// Darwin `libpthread` start flag: apply explicit scheduling parameters on creation.
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;

/// Darwin `libpthread` start flag: create thread in `PTHREAD_CREATE_DETACHED` state.
pub const PTHREAD_START_DETACHED: u32 = 0x0400_0000;

/// Darwin `libpthread` start flag: low bits encode initial Darwin QoS class.
pub const PTHREAD_START_QOSCLASS: u32 = 0x0800_0000;

/// Mask of recognized `PTHREAD_START_*` high-byte attribute flags.
pub const PTHREAD_START_FLAGS_MASK: u32 =
    PTHREAD_START_CUSTOM | PTHREAD_START_SETSCHED | PTHREAD_START_DETACHED | PTHREAD_START_QOSCLASS;

/// Default kernel-allocated Darwin BSD thread stack size (`512 KiB`).
pub const BSDTHREAD_DEFAULT_STACK_SIZE: usize = 0x0008_0000;

/// Leading stack guard region byte size (`4 KiB`).
pub const BSDTHREAD_GUARD_PAGE_SIZE: usize = 0x1000;

/// Trailing `_opaque_pthread_t` + TSD block allocation size above top of stack (`8 KiB`).
pub const BSDTHREAD_PTHREAD_STRUCT_SIZE: usize = 0x2000;

/// Minimum clamped kernel-allocated BSD thread stack size (`16 KiB`).
pub const BSDTHREAD_MIN_STACK_SIZE: usize = 0x4000;

/// Maximum clamped kernel-allocated BSD thread stack size (`8 MiB`).
pub const BSDTHREAD_MAX_STACK_SIZE: usize = 0x0080_0000;

/// 4 KiB page offset bitmask (`u64`) for `pthread_t` and stack base alignment checks.
pub const BSDTHREAD_PAGE_OFFSET_MASK: u64 = 0xFFF;

/// 4 KiB page rounding mask (`usize`) for stack size alignment.
pub const BSDTHREAD_PAGE_ALIGN_MASK: usize = 0xFFF;

/// Canonical user virtual address base for kernel-allocated Darwin `libpthread` stacks.
pub const BSDTHREAD_STACK_REGION_BASE: u64 = 0x0000_7000_1000_0000;

/// Virtual address stride per stack allocation slot (`2 MiB`).
pub const BSDTHREAD_STACK_SLOT_STRIDE: u64 = 0x0020_0000;

/// Total rotating stack hint slots in the `BSDTHREAD_STACK_REGION_BASE` arena (`4096`).
pub const BSDTHREAD_MAX_STACK_SLOTS: u64 = 4096;

/// 64-bit `_opaque_pthread_t.__sig` magic written at `pthread_va` (`"THRDRXNU"`).
pub const PTHREAD_SIGNATURE_MAGIC: u64 = 0x5448_5244_5258_4E55;

/// Byte offset inside `_opaque_pthread_t` where the initial thread entry `func_va` is staged.
pub const PTHREAD_FUNC_VA_OFFSET: u64 = 8;

/// Maximum user C-string pathname length accepted by `#537 pivot_root`.
pub const PIVOT_ROOT_PATH_MAX_LEN: usize = 1024;

/// Effective UID required for `#537 pivot_root` container rootfs isolation (`0` / root).
pub const PIVOT_ROOT_SUPERUSER_UID: u32 = 0;

/// PID 1 (`launchd` / `init`) sentinel refused by `#537 pivot_root` with `EBUSY`.
pub const PIVOT_ROOT_INIT_PID: u32 = 1;

/// Canonical root directory path (`"/"`) used to detect `#537 pivot_root` rollback requests.
pub const PIVOT_ROOT_CANONICAL_ROOT: &str = "/";
