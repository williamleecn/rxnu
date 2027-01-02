#![forbid(unsafe_code)]

//! Stage M66 (`v12.1.0`) + Wave 26 Phase 160 — Darwin 25 (`xnu-12377.121.6`)
//! POSIX Named Semaphore (`bsd/sys/posix_sem.h`, `bsd/kern/posix_sem.c`),
//! POSIX Shared Memory (`bsd/sys/posix_shm.h`, `bsd/kern/posix_shm.c`),
//! Pipe (`bsd/sys/pipe.h`), and File Descriptor Table (`bsd/sys/filedesc.h`)
//! Constants & Pure Helpers.

// ---------------------------------------------------------------------------
// POSIX Named Semaphore (`bsd/sys/posix_sem.h`, `bsd/sys/semaphore.h`)
// ---------------------------------------------------------------------------

/// Maximum length of a POSIX named semaphore segment (`bsd/sys/posix_sem.h`: `PSEMNAMLEN = 31`).
pub const PSEMNAMLEN: usize = 31;

/// Maximum value of a POSIX semaphore (`bsd/sys/semaphore.h`: `SEM_VALUE_MAX = 32767`).
pub const SEM_VALUE_MAX: i32 = 32_767;

/// Maximum concurrent POSIX named semaphores in kernel namespace (`posix_sem_max`).
pub const MAX_POSIX_SEMAPHORES: usize = 1024;

/// Distinct handle base for `DTYPE_PSXSEM` descriptors so regular FDs (`0..1023`) passed to
/// `sem_wait`/`sem_post`/`sem_close` deterministically fail with `EBADF = 9`.
pub const PSEM_HANDLE_BASE: i32 = 0x4000;

/// Distinct upper tag bit for `SchedProcState::BlockedSemaphore { sem_kuid }` so POSIX named
/// semaphore wakeups never collide with Mach `semaphore_create` KUIDs.
pub const PSEM_KUID_TAG: u64 = 1u64 << 61;

/// Number of 64B cache-line-aligned `IrqRwLock` shards backing `PosixSemSubsystem`.
pub const POSIX_SEM_SHARDS: usize = 16;

/// Verbatim Darwin 25 `bsd/sys/posix_sem.h` lifecycle flags (`pseminfo.psem_flags`).
pub const PSEM_NONE: u32 = 1;
pub const PSEM_DEFINED: u32 = 2;
pub const PSEM_ALLOCATED: u32 = 4;
pub const PSEM_MAPPED: u32 = 8;
pub const PSEM_INUSE: u32 = 0x10;
pub const PSEM_REMOVED: u32 = 0x20;
pub const PSEM_INCREATE: u32 = 0x40;
pub const PSEM_INDELETE: u32 = 0x80;

// ---------------------------------------------------------------------------
// POSIX Shared Memory (`bsd/sys/posix_shm.h`, `bsd/kern/posix_shm.c`)
// ---------------------------------------------------------------------------

/// Maximum length of a POSIX shared memory object name (`bsd/sys/posix_shm.h`: `PSHMNAMLEN = 31`).
pub const PSHMNAMLEN: usize = 31;

/// Active Darwin 25 `bsd/kern/posix_shm.c` `pshm_flags` values:
/// `PSHM_ALLOCATED`, `PSHM_MAPPED`, `PSHM_INUSE`, `PSHM_REMOVED`, `PSHM_ALLOCATING`.
/// Legacy/historical bits (`PSHM_NONE`, `PSHM_DEFINED`, `PSHM_INCREATE`, `PSHM_INDELETE`,
/// `PSHM_SUBMAP`) are retained for completeness and match the semaphore lifecycle bit positions.
pub const PSHM_NONE: u32 = 0x001;
pub const PSHM_DEFINED: u32 = 0x002;
pub const PSHM_ALLOCATED: u32 = 0x004;
pub const PSHM_MAPPED: u32 = 0x008;
pub const PSHM_INUSE: u32 = 0x010;
pub const PSHM_REMOVED: u32 = 0x020;
pub const PSHM_INCREATE: u32 = 0x040;
pub const PSHM_INDELETE: u32 = 0x080;
pub const PSHM_ALLOCATING: u32 = 0x100;
pub const PSHM_SUBMAP: u32 = 0x200;

// ---------------------------------------------------------------------------
// Pipe (`bsd/sys/pipe.h`)
// ---------------------------------------------------------------------------

/// Default pipe buffer size (`bsd/sys/pipe.h`: `PIPE_SIZE = 16384`).
pub const PIPE_SIZE: usize = 16_384;

/// Maximum kernel virtual address space allocated to pipes (`PIPE_KVAMAX = 16 MiB`).
pub const PIPE_KVAMAX: usize = 16 * 1024 * 1024;

/// Large pipe buffer size (`bsd/sys/pipe.h`: `BIG_PIPE_SIZE = 64 KiB`).
pub const BIG_PIPE_SIZE: usize = 64 * 1024;

/// Small pipe buffer size (`bsd/sys/pipe.h`: `SMALL_PIPE_SIZE = PAGE_SIZE`).
pub const SMALL_PIPE_SIZE: usize = 4096;

/// Minimum write size triggering direct-write mode (`bsd/sys/pipe.h`: `PIPE_MINDIRECT = 8192`).
pub const PIPE_MINDIRECT: usize = 8192;

/// Number of 4 KiB pages for a `BIG_PIPE_SIZE` direct mapping (`BIG_PIPE_SIZE / 4096 + 1 = 17`).
pub const PIPENPAGES: usize = (BIG_PIPE_SIZE / SMALL_PIPE_SIZE) + 1;

/// Darwin 25 `bsd/sys/pipe.h` `pipe_state` bit flags.
/// Note: `PIPE_SEL` (`0x040`) and `PIPE_KNOTE` (`0x1000`) are commented-out historical
/// definitions in `xnu-12377.121.6/bsd/sys/pipe.h` preserved here for ABI mask completeness.
pub const PIPE_ASYNC: u32 = 0x0004;
pub const PIPE_WANTR: u32 = 0x0008;
pub const PIPE_WANTW: u32 = 0x0010;
pub const PIPE_WANT: u32 = 0x0020;
pub const PIPE_SEL: u32 = 0x0040;
pub const PIPE_EOF: u32 = 0x0080;
pub const PIPE_LOCKFL: u32 = 0x0100;
pub const PIPE_LWANT: u32 = 0x0200;
pub const PIPE_DIRECTW: u32 = 0x0400;
pub const PIPE_DIRECTOK: u32 = 0x0800;
pub const PIPE_KNOTE: u32 = 0x1000;
pub const PIPE_DRAIN: u32 = 0x2000;
pub const PIPE_WSELECT: u32 = 0x4000;
pub const PIPE_DEAD: u32 = 0x8000;

/// Selects the Darwin pipe buffer allocation size for a given write length and
/// current system-wide pipe KVA usage (`bsd/sys/pipe.h` / `bsd/kern/sys_pipe.c`).
#[inline]
pub const fn select_darwin_pipe_buffer_size(write_len: usize, current_pipe_kva: usize) -> usize {
    if current_pipe_kva >= PIPE_KVAMAX {
        SMALL_PIPE_SIZE
    } else if write_len >= PIPE_MINDIRECT && current_pipe_kva + BIG_PIPE_SIZE <= PIPE_KVAMAX {
        BIG_PIPE_SIZE
    } else if current_pipe_kva + PIPE_SIZE <= PIPE_KVAMAX {
        PIPE_SIZE
    } else {
        SMALL_PIPE_SIZE
    }
}

// ---------------------------------------------------------------------------
// File Descriptor Table (`bsd/sys/filedesc.h`)
// ---------------------------------------------------------------------------

/// Default per-process descriptor table slots (`bsd/sys/filedesc.h`: `NDFILE = 25`).
pub const NDFILE: usize = 25;

/// Descriptor table expansion increment (`bsd/sys/filedesc.h`: `NDEXTENT = 50`).
pub const NDEXTENT: usize = 50;

/// Verbatim Darwin 25 `filedesc_flags_t` (`bsd/sys/filedesc.h`).
pub const FD_CHROOT: u8 = 0x01;
pub const FD_WORKLOOP: u8 = 0x02;
pub const FD_ABOVE_SOFT_LIMIT: u8 = 0x04;
pub const FD_ABOVE_HARD_LIMIT: u8 = 0x08;
pub const KQWL_ABOVE_SOFT_LIMIT: u8 = 0x10;
pub const KQWL_ABOVE_HARD_LIMIT: u8 = 0x20;

/// Flags inherited across `fork()` (`bsd/sys/filedesc.h`: `FILEDESC_FORK_INHERITED_MASK`).
pub const FILEDESC_FORK_INHERITED_MASK: u8 = FD_CHROOT;

/// Sentinel values for disabled per-process FD and kqueue workloop limits (`bsd/sys/filedesc.h`).
pub const FD_LIMIT_SENTINEL: i32 = -1;
pub const KQWL_LIMIT_SENTINEL: i32 = -1;

/// Per-process open file descriptor flags (`UF_EXCLOSE`/`UF_FORKCLOSE` classic BSD bits `0x01`/`0x02`;
/// `UF_RESERVED`..`UF_INHERIT` verbatim from `xnu-12377.121.6/bsd/sys/filedesc.h`).
pub const UF_EXCLOSE: u8 = 0x01;
pub const UF_FORKCLOSE: u8 = 0x02;
pub const UF_RESERVED: u8 = 0x04;
pub const UF_CLOSING: u8 = 0x08;
pub const UF_RESVWAIT: u8 = 0x10;
pub const UF_INHERIT: u8 = 0x20;

/// Returns `true` if a file descriptor with `uf_flags` survives `fork()`.
/// Descriptors marked `UF_FORKCLOSE`, `UF_CLOSING`, or `UF_RESERVED` are excluded.
#[inline]
pub const fn darwin_uf_survives_fork(uf_flags: u8) -> bool {
    (uf_flags & (UF_FORKCLOSE | UF_CLOSING | UF_RESERVED)) == 0
}

/// Returns `true` if a file descriptor with `uf_flags` survives `execve()`.
/// Descriptors marked `UF_EXCLOSE`, `UF_CLOSING`, or `UF_RESERVED` are closed on exec.
#[inline]
pub const fn darwin_uf_survives_exec(uf_flags: u8) -> bool {
    (uf_flags & (UF_EXCLOSE | UF_CLOSING | UF_RESERVED)) == 0
}
