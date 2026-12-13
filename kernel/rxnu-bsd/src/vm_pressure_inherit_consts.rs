#![forbid(unsafe_code)]

//! Stage M103 (`v19.3.0`) — Darwin XNU Virtual Memory Pressure Monitor (`#296 vm_pressure_monitor`,
//! `xnu/bsd/sys/kern_memorystatus.h`), Fork Address-Space Inheritance Governance (`#250 minherit`,
//! `xnu/bsd/sys/mman.h`), and Process-Wide Page Residency Wiring (`#324 mlockall` / `#325 munlockall`)
//! Constants + `sysctl kern.vm_pressure_inherit_summary` (`[1, 184]`).

/// Darwin BSD syscall `#250 minherit(void *addr, size_t len, int inherit)`.
pub const SYS_MINHERIT: u32 = 250;
/// Darwin BSD syscall `#296 vm_pressure_monitor(int wait_for_pressure, int nsecs_monitored, uint32_t *pages_reclaimed)`.
pub const SYS_VM_PRESSURE_MONITOR: u32 = 296;
/// Darwin BSD syscall `#324 mlockall(int flags)`.
pub const SYS_MLOCKALL: u32 = 324;
/// Darwin BSD syscall `#325 munlockall(void)`.
pub const SYS_MUNLOCKALL: u32 = 325;

/// Share region physical mapping across `fork()` (`xnu/osfmk/mach/vm_inherit.h`).
pub const VM_INHERIT_SHARE: i32 = 0;
/// Copy-on-write clone region across `fork()` (Darwin default).
pub const VM_INHERIT_COPY: i32 = 1;
/// Strip/unmap region from child address space on `fork()` (`arc4random` zero-on-fork safety).
pub const VM_INHERIT_NONE: i32 = 2;
/// Donate copy region on `fork()` (transitions to `VM_INHERIT_COPY` in child).
pub const VM_INHERIT_DONATE_COPY: i32 = 3;

/// Wire all pages currently mapped into the calling process's address space (`bsd/sys/mman.h`).
pub const MCL_CURRENT: i32 = 0x0001;
/// Wire all pages mapped into the calling process's address space in the future (`bsd/sys/mman.h`).
pub const MCL_FUTURE: i32 = 0x0002;
/// Valid bitmask for `#324 mlockall(int flags)` (`MCL_CURRENT | MCL_FUTURE`).
pub const MCL_VALID_MASK: i32 = 0x0003;

/// System physical memory pressure level: normal availability (`0`).
pub const VM_PRESSURE_LEVEL_NORMAL: u32 = 0;
/// System physical memory pressure level: warning threshold (`1`).
pub const VM_PRESSURE_LEVEL_WARN: u32 = 1;
/// System physical memory pressure level: critical reclamation threshold (`2`).
pub const VM_PRESSURE_LEVEL_CRITICAL: u32 = 2;

/// Canonical 4 KiB Darwin `x86_64` virtual memory page size in bytes.
pub const VM_PAGE_SIZE: u64 = 4096;
/// Canonical 4 KiB page offset alignment mask (`VM_PAGE_SIZE - 1`).
pub const VM_PAGE_MASK: u64 = 4095;
/// Canonical `x86_64` user virtual address upper bound (`128 TiB`).
pub const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Default per-process lockable page ceiling (`16,384` 4 KiB pages = `64 MiB`) when `RLIMIT_MEMLOCK` is infinite.
pub const DEFAULT_RLIMIT_MEMLOCK_PAGES: u64 = 16384;
/// Bounded ring capacity for `#296 vm_pressure_monitor` reclamation history events.
pub const PRESSURE_RING_CAPACITY: usize = 64;

/// `CTL_KERN` (`1`) leaf OID for `kern.vm_pressure_inherit_summary` (`[1, 184]`).
pub const KERN_VM_PRESSURE_INHERIT_SUMMARY_OID: i32 = 184;

/// Nanoseconds per second for monotonic pressure-window conversion.
pub const VM_PRESSURE_NS_PER_SEC: u64 = 1_000_000_000;
/// Byte width of the optional `uint32_t *pages_reclaimed` out-parameter in `#296 vm_pressure_monitor`.
pub const VM_PRESSURE_U32_WIRE_LEN: usize = 4;
/// Minimum resident page floor wired when `#324 mlockall` runs against a live user task.
pub const VM_MIN_MLOCKALL_RESIDENT_PAGES: u64 = 1;
