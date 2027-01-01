//! Stage M66 (`v12.1.0`) — Darwin / POSIX Named Semaphore (`#268..#273` & `#420`,
//! `xnu/bsd/kern/posix_sem.c` & `xnu/bsd/sys/semaphore.h`) & Persistent `shm_open` Constants.

/// Maximum length of a POSIX named semaphore segment (`xnu/bsd/kern/posix_sem.c`: `PSEMNAMLEN = 31`).
pub const PSEMNAMLEN: usize = 31;

/// Maximum value of a POSIX semaphore (`xnu/bsd/sys/semaphore.h`: `SEM_VALUE_MAX = 32767`).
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
