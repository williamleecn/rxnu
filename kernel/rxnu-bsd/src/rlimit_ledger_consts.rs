//! Stage M55 (`v10.0.0` GA) — Darwin XNU POSIX Resource Limits (`bsd/sys/resource.h`),
//! `proc_pid_rusage` (`RUSAGE_INFO_V0..V6`), Mach Task `ledger` (`#373`, `osfmk/kern/ledger.h`),
//! & Jetsam `memorystatus_control` (`#440`/`#453`/`#534`, `bsd/sys/kern_memorystatus.h`) Constants.

// POSIX / Darwin `getrlimit` (`#194`) & `setrlimit` (`#195`) resource selectors (`bsd/sys/resource.h`)
pub const RLIMIT_CPU: usize = 0;
pub const RLIMIT_FSIZE: usize = 1;
pub const RLIMIT_DATA: usize = 2;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_CORE: usize = 4;
pub const RLIMIT_AS: usize = 5;
pub const RLIMIT_MEMLOCK: usize = 6;
pub const RLIMIT_NPROC: usize = 7;
pub const RLIMIT_NOFILE: usize = 8;
pub const RLIM_NLIMITS: usize = 9;

/// `_RLIMIT_POSIX_FLAG` (`0x1000`) ORed into `resource` by Darwin `libsystem_c` `getrlimit`/`setrlimit`.
pub const RLIM_POSIX_FLAG: u32 = 0x1000;
/// `RLIM_INFINITY` (`((__uint64_t)1 << 63) - 1`).
pub const RLIM_INFINITY: u64 = 0x7FFF_FFFF_FFFF_FFFF;

pub const DEFAULT_RLIMIT_STACK_CUR: u64 = 8 * 1024 * 1024;
pub const DEFAULT_RLIMIT_STACK_MAX: u64 = 64 * 1024 * 1024;
pub const DEFAULT_RLIMIT_NOFILE_CUR: u64 = 1024;
pub const DEFAULT_RLIMIT_NOFILE_MAX: u64 = 10240;
pub const DEFAULT_RLIMIT_NPROC_CUR: u64 = 512;
pub const DEFAULT_RLIMIT_NPROC_MAX: u64 = 1024;
pub const OPEN_MAX_DARWIN: u64 = 10240;

// `proc_rlimit_control` (`#446`) flavors (`bsd/sys/resource.h`)
pub const RLIMIT_WAKEUPS_MONITOR: i32 = 0x1;
pub const RLIMIT_CPU_USAGE_MONITOR: i32 = 0x2;
pub const RLIMIT_THREAD_CPULIMITS: i32 = 0x3;
pub const RLIMIT_FOOTPRINT_INTERVAL: i32 = 0x4;
pub const FOOTPRINT_INTERVAL_RESET: u32 = 0x1;
/// Source compatibility alias (`xnu-12377.121.6/bsd/sys/resource.h`).
pub const RLIMIT_RSS: i32 = RLIMIT_AS as i32;

/// Process scheduling priority bounds (`xnu-12377.121.6/bsd/sys/resource.h`).
pub const PRIO_MIN: i32 = -20;
pub const PRIO_MAX: i32 = 20;

// `proc_pid_rusage` (`SYS_PROC_INFO = #336`, `PROC_INFO_CALL_PIDRUSAGE = 9`) flavors & exact `x86_64` wire sizes
pub const RUSAGE_INFO_V0: i32 = 0;
pub const RUSAGE_INFO_V1: i32 = 1;
pub const RUSAGE_INFO_V2: i32 = 2;
pub const RUSAGE_INFO_V3: i32 = 3;
pub const RUSAGE_INFO_V4: i32 = 4;
pub const RUSAGE_INFO_V5: i32 = 5;
pub const RUSAGE_INFO_V6: i32 = 6;
pub const RUSAGE_INFO_CURRENT: i32 = RUSAGE_INFO_V6;
/// `ri_proc_flags` bit indicating the process has reslid the shared cache (`resource.h`).
pub const RU_PROC_RUNS_RESLIDE: u64 = 0x0000_0001;

pub const SIZEOF_RUSAGE_INFO_V0: usize = 96;
pub const SIZEOF_RUSAGE_INFO_V1: usize = 144;
pub const SIZEOF_RUSAGE_INFO_V2: usize = 160;
pub const SIZEOF_RUSAGE_INFO_V3: usize = 232;
pub const SIZEOF_RUSAGE_INFO_V4: usize = 296;
pub const SIZEOF_RUSAGE_INFO_V5: usize = 304;
pub const SIZEOF_RUSAGE_INFO_V6: usize = 464;
pub const SIZEOF_POSIX_RUSAGE: usize = 144;

// Mach Task `ledger` (`#373`, `osfmk/kern/ledger.h`) commands & struct wire sizes
pub const LEDGER_INFO: i32 = 0;
pub const LEDGER_ENTRY_INFO: i32 = 1;
pub const LEDGER_TEMPLATE_INFO: i32 = 2;
pub const LEDGER_LIMIT: i32 = 3;
pub const LEDGER_ENTRY_INFO_V2: i32 = 4;
pub const LEDGER_MAX_CMD: i32 = LEDGER_ENTRY_INFO_V2;

pub const LEDGER_NAME_MAX: usize = 32;
pub const SIZEOF_LEDGER_INFO: usize = 48;
pub const SIZEOF_LEDGER_ENTRY_INFO: usize = 48;
pub const SIZEOF_LEDGER_ENTRY_INFO_V2: usize = 80;
pub const SIZEOF_LEDGER_TEMPLATE_INFO: usize = 96;
pub const SIZEOF_LEDGER_LIMIT_ARGS: usize = 48;
pub const RXNU_TASK_LEDGER_ENTRY_COUNT: usize = 5;

pub const LEDGER_IDX_CPU_TIME: usize = 0;
pub const LEDGER_IDX_TKM_PRIVATE: usize = 1;
pub const LEDGER_IDX_PHYS_FOOTPRINT: usize = 2;
pub const LEDGER_IDX_WIRED_MEM: usize = 3;
pub const LEDGER_IDX_PAGEINS: usize = 4;

// Darwin Jetsam `memorystatus_control` (`#440`, `bsd/sys/kern_memorystatus.h`) commands & bands
pub const MEMORYSTATUS_CMD_GET_PRIORITY_LIST: u32 = 1;
pub const MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES: u32 = 2;
pub const MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT: u32 = 3;
pub const MEMORYSTATUS_CMD_GET_PRESSURE_STATUS: u32 = 4;
pub const MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK: u32 = 5;
pub const MEMORYSTATUS_CMD_SET_JETSAM_MEMORY_LIMIT: u32 = 6;
pub const MEMORYSTATUS_CMD_GET_PRIORITY_LIST_V2: u32 = 35;

pub const JETSAM_PRIORITY_IDLE: i32 = 0;
pub const JETSAM_PRIORITY_IDLE_DEFERRED: i32 = 10;
pub const JETSAM_PRIORITY_FOREGROUND_SUPPORT: i32 = 90;
pub const JETSAM_PRIORITY_FOREGROUND: i32 = 100;
pub const JETSAM_PRIORITY_DEFAULT: i32 = 180;

pub const SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY: usize = 24;
pub const SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES: usize = 16;
pub const DEFAULT_SYSTEM_TOTAL_RAM_BYTES: u64 = 2048 * 1024 * 1024;
pub const MIN_REPORTED_AVAILABLE_RAM_BYTES: u64 = 256 * 1024 * 1024;

/// Number of 64-byte cache-line-aligned `IrqRwLock` shards backing `RlimitLedgerSubsystem`.
pub const RLIMIT_LEDGER_SHARDS: usize = 16;
