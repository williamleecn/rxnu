#![forbid(unsafe_code)]

//! Stage M118 (`v22.3.0`) — Darwin Thread Signal/Cancellation State Machine
//! (`#331 __disable_threadsignal`, `#332 __pthread_markcancel`, `#333 __pthread_canceled`),
//! Per-Thread Working Directory (`#348 __pthread_chdir`, `#349 __pthread_fchdir`),
//! `#61 chroot` Root Jail Ledger & `sysctl kern.pthread_cwd_cancel_summary` (`[1, 199]`) Constants.

/// Darwin BSD syscall `#61 chroot(const char *dirname)`.
pub const SYS_CHROOT: u32 = 61;

/// Darwin BSD syscall `#331 __disable_threadsignal(int value)`.
pub const SYS_DISABLE_THREADSIGNAL: u32 = 331;

/// Darwin BSD syscall `#332 __pthread_markcancel(int thread_port)`.
pub const SYS_PTHREAD_MARKCANCEL: u32 = 332;

/// Darwin BSD syscall `#333 __pthread_canceled(int action)`.
pub const SYS_PTHREAD_CANCELED: u32 = 333;

/// Darwin BSD syscall `#348 __pthread_chdir(const char *path)`.
pub const SYS_PTHREAD_CHDIR: u32 = 348;

/// Darwin BSD syscall `#349 __pthread_fchdir(int fd)`.
pub const SYS_PTHREAD_FCHDIR: u32 = 349;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.pthread_cwd_cancel_summary` (`[1, 199]`).
pub const KERN_PTHREAD_CWD_CANCEL_SUMMARY_OID: i32 = 199;

/// XNU `bsd/kern/pthread_shims.c` `#333 __pthread_canceled` query action (`0`):
/// returns `Ok(0)` iff cancellation is enabled and pending on the calling thread, else `EINVAL`.
pub const PTHREAD_CANCELED_QUERY: i32 = 0;

/// XNU `bsd/kern/pthread_shims.c` `#333 __pthread_canceled` enable-cancellation action (`1`).
pub const PTHREAD_CANCELED_ENABLE: i32 = 1;

/// XNU `bsd/kern/pthread_shims.c` `#333 __pthread_canceled` disable-cancellation action (`2`).
pub const PTHREAD_CANCELED_DISABLE: i32 = 2;

/// Darwin `#349 __pthread_fchdir(-1)` sentinel file descriptor clearing per-thread CWD override.
pub const PTHREAD_FCHDIR_RESET_FD: i32 = -1;

/// Maximum user C-string path buffer length (`PATH_MAX = 1024`) for `#348 __pthread_chdir` & `#61 chroot`.
pub const PTHREAD_PATH_MAX: usize = 1024;

/// Superuser effective UID (`0`) required for `#61 chroot`.
pub const CHROOT_SUPERUSER_EUID: u32 = 0;

/// Synthetic thread self-port sentinel (`1`) accepted by `#332 __pthread_markcancel`.
pub const PTHREAD_SELF_PORT_SENTINEL: u32 = 1;

/// POSIX `st_mode` file-type bitmask (`S_IFMT = 0o170000`) and directory mode (`S_IFDIR = 0o040000`).
pub const PTHREAD_S_IFMT_MASK: u16 = 0o170000;
pub const PTHREAD_S_IFDIR_MODE: u16 = 0o040000;

/// Canonical root directory path (`"/"`).
pub const PTHREAD_ROOT_DIR: &str = "/";
