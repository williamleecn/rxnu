#![forbid(unsafe_code)]

//! Stage M105 (`v20.0.0` Major Milestone GA) — Darwin `#519 register_uexc_handler`
//! User-Space Fast Exception Trampoline, `#433..#436 pid_suspend/pid_resume/pid_hibernate/pid_shutdown_sockets`
//! App-Nap Freeze Lifecycle, & `sysctl kern.pid_freeze_uexc_summary` (`[1, 186]`) ABI Constants.

/// Darwin BSD syscall `#433 pid_suspend(int pid)`.
pub const SYS_PID_SUSPEND: u32 = 433;

/// Darwin BSD syscall `#434 pid_resume(int pid)`.
pub const SYS_PID_RESUME: u32 = 434;

/// Darwin BSD syscall `#435 pid_hibernate(int pid)`.
pub const SYS_PID_HIBERNATE: u32 = 435;

/// Darwin BSD syscall `#436 pid_shutdown_sockets(int pid, int level)`.
pub const SYS_PID_SHUTDOWN_SOCKETS: u32 = 436;

/// Darwin BSD syscall `#519 register_uexc_handler(user_addr_t handler_va, user_addr_t stack_va)`.
pub const SYS_REGISTER_UEXC_HANDLER: u32 = 519;

/// `pid_shutdown_sockets` level `1`: disconnect background/defunct service sockets (`SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC`).
pub const SHUTDOWN_SOCKET_LEVEL_DISCONNECT_SVC: i32 = 1;

/// `pid_shutdown_sockets` level `2`: disconnect all active network sockets (`SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL`).
pub const SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL: i32 = 2;

/// Minimum valid non-zero canonical user-space trampoline / stack virtual address (`0x1000`, above page zero).
pub const USER_MIN_TRAMPOLINE_VA: u64 = 0x0000_0000_0000_1000;

/// Maximum valid canonical 48-bit x86_64 user-space virtual address (`0x0000_7FFF_FFFF_F000`, rejects kernel high-half VAs).
pub const USER_MAX_CANONICAL_VA: u64 = 0x0000_7FFF_FFFF_F000;

/// 16-byte ABI stack alignment bitmask required for `register_uexc_handler` user exception stack pointers.
pub const UEXC_STACK_ALIGN_MASK: u64 = 0xF;

/// Protected Darwin `kernel_task` PID (`0`) immune to `pid_suspend`/`pid_resume`/`pid_hibernate`/`pid_shutdown_sockets`.
pub const PID_KERNEL_TASK: i32 = 0;

/// Protected Darwin PID 1 (`/sbin/launchd`) immune to App-Nap freeze/resume/hibernate/socket-shutdown operations.
pub const PID_LAUNCHD: i32 = 1;

/// Maximum permitted nested `pid_suspend` reference count per target process (`64`).
pub const MAX_NESTED_SUSPEND_COUNT: u32 = 64;

/// Minimum clean-page eviction credit accounted per `#435 pid_hibernate` freeze cycle (`32` pages / `128 KiB`).
pub const DEFAULT_HIBERNATE_EVICTED_PAGES: u64 = 32;

/// Total completed RXNU kernel architectural milestones at `v20.0.0` Major Milestone GA (`105`).
pub const RXNU_V20_MILESTONE_COUNT: u32 = 105;

/// Total isolated Intel VT-d IOMMU DMA protection domains active in `v20.0.0` (`21`).
pub const RXNU_V20_VTD_DOMAINS: u32 = 21;

/// `CTL_KERN` leaf OID for `sysctl kern.pid_freeze_uexc_summary` (`[1, 186]`).
pub const KERN_PID_FREEZE_UEXC_SUMMARY_OID: i32 = 186;

/// Alias for `CTL_KERN` leaf OID `186` (`kern.pid_freeze_uexc_summary`).
pub const CTL_KERN_PID_FREEZE_UEXC_SUMMARY: i32 = KERN_PID_FREEZE_UEXC_SUMMARY_OID;

/// Release version tag reported by `kern.pid_freeze_uexc_summary` (`"v20.0.0"`).
pub const RXNU_V20_RELEASE_TAG: &str = "v20.0.0";

/// Superuser effective UID (`0`) required for `#433..#436` process freeze lifecycle operations.
pub const SUPERUSER_EUID: u32 = 0;
