#![forbid(unsafe_code)]

//! Wave 1 Track A3 & Phase LVII (`M282b`, `v56.0.0` GA) — Darwin 24.2 / macOS 26.7.3 Tahoe
//! (`x86_64` LP64) Native CLI Introspection Constants, MIG Routine/Flavor Identifiers,
//! `#336 proc_info` Wire Sizes, `648`-Byte `struct kinfo_proc` Exact Offsets, `KERN_PROCARGS2`,
//! `vm_statistics64`, `mach_task_basic_info`, `#pragma pack(4)` `task_vm_info` (`phys_footprint`
//! at `+120` / `w[30..31]`), `TASK_KERNELMEMORY_INFO`, `TASK_POWER_INFO_V2`, and `TIOCGWINSZ`
//! Geometry Fallbacks powering unmodified Apple `/usr/bin/top` (`libtop` + `ncurses`) and `/bin/ps`.

// ============================================================================
// 1. Mach Host, Processor & Processor-Set MIG Routines & Flavors
// ============================================================================

/// `xnu/osfmk/mach/mach_host.defs`: `host_info` (`MIG 200`).
pub const MIG_HOST_INFO_ID: i32 = 200;
/// `xnu/osfmk/mach/mach_host.defs`: `host_processor_info` (`MIG 204`).
pub const MIG_HOST_PROCESSOR_INFO_ID: i32 = 204;
/// `xnu/osfmk/mach/mach_host.defs`: `processor_set_default` (`MIG 213`).
pub const MIG_PROCESSOR_SET_DEFAULT_ID: i32 = 213;
/// `xnu/osfmk/mach/mach_host.defs`: `host_statistics` (`MIG 216`).
pub const MIG_HOST_STATISTICS_ID: i32 = 216;
/// `xnu/osfmk/mach/mach_host.defs`: `host_statistics64` (`MIG 219`).
pub const MIG_HOST_STATISTICS64_ID: i32 = 219;

/// `xnu/osfmk/mach/host_priv.defs`: `host_processors` (`MIG 407`).
pub const MIG_HOST_PROCESSORS_ID: i32 = 407;
/// `xnu/osfmk/mach/host_priv.defs`: `host_processor_sets` (`MIG 419`).
pub const MIG_HOST_PROCESSOR_SETS_ID: i32 = 419;
/// `xnu/osfmk/mach/host_priv.defs`: `host_processor_set_priv` (`MIG 420`).
pub const MIG_HOST_PROCESSOR_SET_PRIV_ID: i32 = 420;

/// `xnu/osfmk/mach/processor_set.defs`: `processor_set_statistics` (`MIG 4000`).
pub const MIG_PROCESSOR_SET_STATISTICS_ID: i32 = 4000;
/// `xnu/osfmk/mach/processor_set.defs`: `processor_set_tasks` (`MIG 4005`).
pub const MIG_PROCESSOR_SET_TASKS_ID: i32 = 4005;
/// `xnu/osfmk/mach/processor_set.defs`: `processor_set_threads` (`MIG 4006`).
pub const MIG_PROCESSOR_SET_THREADS_ID: i32 = 4006;
/// `xnu/osfmk/mach/processor_set.defs`: `processor_set_info` (`MIG 4009`).
pub const MIG_PROCESSOR_SET_INFO_ID: i32 = 4009;
/// `xnu/osfmk/mach/processor_set.defs`: `processor_set_tasks_with_flavor` (`MIG 4010`).
pub const MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR_ID: i32 = 4010;

/// Mach Trap `#44`: `task_name_for_pid(target_tport, pid, &tn)`.
pub const MACH_TRAP_TASK_NAME_FOR_PID_NUM: u32 = 44;
/// Mach Trap `#45`: `task_for_pid(target_tport, pid, &t)`.
pub const MACH_TRAP_TASK_FOR_PID_NUM: u32 = 45;
/// Mach Trap `#46`: `pid_for_task(t, &pid)`.
pub const MACH_TRAP_PID_FOR_TASK_NUM: u32 = 46;

/// `processor_set_tasks_with_flavor` (`MIG 4010`) `mach_task_flavor_t` values (`mach/mach_types.h`).
pub const TASK_FLAVOR_CONTROL: u32 = 0;
pub const TASK_FLAVOR_READ: u32 = 1;
pub const TASK_FLAVOR_INSPECT: u32 = 2;
pub const TASK_FLAVOR_NAME: u32 = 3;

/// `host_info` / `host_statistics` / `host_statistics64` flavor codes (`mach/host_info.h`).
pub const HOST_BASIC_INFO: u32 = 1;
pub const HOST_LOAD_INFO: u32 = 1;
pub const HOST_VM_INFO: u32 = 2;
pub const HOST_CPU_LOAD_INFO: u32 = 3;
pub const HOST_VM_INFO64: u32 = 4;
pub const HOST_EXTMOD_INFO64: u32 = 5;
pub const HOST_EXPIRED_TASK_INFO: u32 = 6;

/// `host_processor_info` flavor codes (`mach/processor_info.h`).
pub const PROCESSOR_BASIC_INFO: u32 = 1;
pub const PROCESSOR_CPU_LOAD_INFO: u32 = 2;

/// `CPU_STATE_*` indices in `host_cpu_load_info` and `processor_cpu_load_info`.
pub const CPU_STATE_USER: usize = 0;
pub const CPU_STATE_SYSTEM: usize = 1;
pub const CPU_STATE_IDLE: usize = 2;
pub const CPU_STATE_NICE: usize = 3;
pub const CPU_STATE_MAX: usize = 4;

/// `natural_t` (`u32`) word counts for Mach host statistics payloads.
pub const HOST_BASIC_INFO_COUNT: usize = 12;
pub const HOST_LOAD_INFO_COUNT: usize = 6;
pub const HOST_VM_INFO_COUNT: usize = 15;
pub const HOST_CPU_LOAD_INFO_COUNT: usize = CPU_STATE_MAX;
pub const HOST_VM_INFO64_REV0_COUNT: usize = 38;
pub const HOST_VM_INFO64_COUNT: usize = 40;
pub const HOST_EXTMOD_INFO64_COUNT: usize = 12;

/// Exact `x86_64` byte size (`160` bytes = `40 * 4`) of `struct vm_statistics64`.
pub const SIZEOF_VM_STATISTICS64: usize = 160;

/// Exact byte offsets inside `struct vm_statistics64` (`xnu/osfmk/mach/vm_statistics.h`).
pub const VM64_OFF_FREE_COUNT: usize = 0;
pub const VM64_OFF_ACTIVE_COUNT: usize = 4;
pub const VM64_OFF_INACTIVE_COUNT: usize = 8;
pub const VM64_OFF_WIRE_COUNT: usize = 12;
pub const VM64_OFF_ZERO_FILL_COUNT: usize = 16;
pub const VM64_OFF_REACTIVATIONS: usize = 24;
pub const VM64_OFF_PAGEINS: usize = 32;
pub const VM64_OFF_PAGEOUTS: usize = 40;
pub const VM64_OFF_FAULTS: usize = 48;
pub const VM64_OFF_COW_FAULTS: usize = 56;
pub const VM64_OFF_LOOKUPS: usize = 64;
pub const VM64_OFF_HITS: usize = 72;
pub const VM64_OFF_PURGES: usize = 80;
pub const VM64_OFF_PURGEABLE_COUNT: usize = 88;
pub const VM64_OFF_SPECULATIVE_COUNT: usize = 92;
pub const VM64_OFF_DECOMPRESSIONS: usize = 96;
pub const VM64_OFF_COMPRESSIONS: usize = 104;
pub const VM64_OFF_SWAPINS: usize = 112;
pub const VM64_OFF_SWAPOUTS: usize = 120;
pub const VM64_OFF_COMPRESSOR_PAGE_COUNT: usize = 128;
pub const VM64_OFF_THROTTLED_COUNT: usize = 132;
pub const VM64_OFF_EXTERNAL_PAGE_COUNT: usize = 136;
pub const VM64_OFF_INTERNAL_PAGE_COUNT: usize = 140;
pub const VM64_OFF_TOTAL_UNCOMPRESSED_IN_COMPRESSOR: usize = 144;
pub const VM64_OFF_SWAPPED_COUNT: usize = 152;

// ============================================================================
// 2. Mach Task (`MIG 3402`/`3405`) & Thread (`MIG 3612`) Introspection
// ============================================================================

pub const MIG_TASK_THREADS_ID: i32 = 3402;
pub const MIG_TASK_INFO_ID: i32 = 3405;
pub const MIG_THREAD_INFO_ID: i32 = 3612;

/// `task_info` flavors (`xnu/osfmk/mach/task_info.h`).
pub const TASK_ABSOLUTETIME_INFO: u32 = 1;
pub const TASK_EVENTS_INFO: u32 = 2;
pub const TASK_THREAD_TIMES_INFO: u32 = 3;
pub const TASK_BASIC_INFO_32: u32 = 4;
pub const TASK_BASIC_INFO_64: u32 = 5;
pub const TASK_KERNELMEMORY_INFO: u32 = 7;
pub const TASK_AUDIT_TOKEN: u32 = 15;
pub const TASK_DYLD_INFO: u32 = 17;
pub const MACH_TASK_BASIC_INFO: u32 = 20;
pub const TASK_POWER_INFO_V2: u32 = 21;
pub const TASK_VM_INFO: u32 = 22;
pub const TASK_VM_INFO_PURGEABLE: u32 = 23;

/// `natural_t` word counts & byte sizes for `task_info` payloads (`#pragma pack(4)`).
pub const TASK_EVENTS_INFO_COUNT: usize = 8;
pub const TASK_THREAD_TIMES_INFO_COUNT: usize = 4;
pub const TASK_BASIC_INFO_64_COUNT: usize = 10;
pub const TASK_KERNELMEMORY_INFO_COUNT: usize = 8;
pub const SIZEOF_TASK_KERNELMEMORY_INFO: usize = 32;
pub const MACH_TASK_BASIC_INFO_COUNT: usize = 12;
pub const SIZEOF_MACH_TASK_BASIC_INFO: usize = 48;
pub const TASK_POWER_INFO_V2_COUNT: usize = 12;
pub const SIZEOF_TASK_POWER_INFO_V2: usize = 48;
pub const TASK_VM_INFO_REV0_COUNT: usize = 29;
pub const TASK_VM_INFO_REV1_COUNT: usize = 68;
pub const TASK_VM_INFO_REV2_COUNT: usize = 87;
pub const TASK_VM_INFO_COUNT: usize = 93;
pub const SIZEOF_TASK_VM_INFO: usize = 372;

/// Exact byte offsets in `struct mach_task_basic_info` (`48` bytes, `#pragma pack(4)`).
pub const MTBI_OFF_VIRTUAL_SIZE: usize = 0;
pub const MTBI_OFF_RESIDENT_SIZE: usize = 8;
pub const MTBI_OFF_RESIDENT_SIZE_MAX: usize = 16;
pub const MTBI_OFF_USER_TIME_SEC: usize = 24;
pub const MTBI_OFF_USER_TIME_USEC: usize = 28;
pub const MTBI_OFF_SYSTEM_TIME_SEC: usize = 32;
pub const MTBI_OFF_SYSTEM_TIME_USEC: usize = 36;
pub const MTBI_OFF_POLICY: usize = 40;
pub const MTBI_OFF_SUSPEND_COUNT: usize = 44;

/// Key `u32` word indices in `task_vm_info_data_t` (`#pragma pack(4)`, `372` bytes = `93` words):
/// - `+0`   (`w[0..1]`):   `virtual_size`
/// - `+8`   (`w[2]`):      `region_count`
/// - `+12`  (`w[3]`):      `page_size` (`4096`)
/// - `+16`  (`w[4..5]`):   `resident_size`
/// - `+24`  (`w[6..7]`):   `resident_size_peak`
/// - `+32`  (`w[8..9]`):   `device`
/// - `+40`  (`w[10..11]`): `device_peak`
/// - `+48`  (`w[12..13]`): `internal` (`peak` at `+56` / `w[14..15]`)
/// - `+64`  (`w[16..17]`): `external` (`peak` at `+72` / `w[18..19]`)
/// - `+80`  (`w[20..21]`): `reusable` (`peak` at `+88` / `w[22..23]`)
/// - `+104` (`w[26..27]`): `purgeable_volatile_resident` (`PURG` column in `top`)
/// - `+120` (`w[30..31]`): `compressed` (`CMPRS` column in `top`, `0` when uncompressed)
/// - `+144` (`w[36..37]`): `phys_footprint` (`MEM` column in macOS 26.7.3 `/usr/bin/top`!)
pub const TVMI_WORD_VIRTUAL_SIZE_LO: usize = 0;
pub const TVMI_WORD_REGION_COUNT: usize = 2;
pub const TVMI_WORD_PAGE_SIZE: usize = 3;
pub const TVMI_WORD_RESIDENT_SIZE_LO: usize = 4;
pub const TVMI_WORD_RESIDENT_PEAK_LO: usize = 6;
pub const TVMI_WORD_DEVICE_LO: usize = 8;
pub const TVMI_WORD_DEVICE_PEAK_LO: usize = 10;
pub const TVMI_WORD_INTERNAL_LO: usize = 12;
pub const TVMI_WORD_INTERNAL_PEAK_LO: usize = 14;
pub const TVMI_WORD_EXTERNAL_LO: usize = 16;
pub const TVMI_WORD_EXTERNAL_PEAK_LO: usize = 18;
pub const TVMI_WORD_REUSABLE_LO: usize = 20;
pub const TVMI_WORD_REUSABLE_PEAK_LO: usize = 22;
pub const TVMI_WORD_PURGEABLE_VOLATILE_RESIDENT_LO: usize = 26;
/// `compressed` sits at `+120` (`w[30..31]`), `phys_footprint` at `+144` (`w[36..37]`), `peak` at `+168` (`w[42..43]`).
pub const TVMI_WORD_COMPRESSED_LO: usize = 30;
pub const TVMI_WORD_PHYS_FOOTPRINT_LO: usize = 36;
pub const TVMI_WORD_PHYS_FOOTPRINT_PEAK_LO: usize = 42;

/// `thread_info` flavors (`xnu/osfmk/mach/thread_info.h`).
pub const THREAD_BASIC_INFO: u32 = 3;
pub const THREAD_IDENTIFIER_INFO: u32 = 4;
pub const THREAD_EXTENDED_INFO: u32 = 5;
pub const THREAD_BASIC_INFO_COUNT: usize = 10;
pub const THREAD_IDENTIFIER_INFO_COUNT: usize = 6;
pub const THREAD_EXTENDED_INFO_COUNT: usize = 28;
pub const TH_STATE_RUNNING: u32 = 1;
pub const TH_STATE_WAITING: u32 = 2;
pub const TH_USAGE_SCALE: u32 = 1000;
pub const POLICY_TIMESHARE_DARWIN: i32 = 1;

// ============================================================================
// 3. BSD `#336 proc_info` Call Numbers, Flavors, Flags & Wire Sizes
// ============================================================================

/// `proc_listpids` (`callnum = 1`) filter types (`xnu/bsd/sys/proc_info.h`).
pub const PROC_ALL_PIDS: u32 = 1;
pub const PROC_PGRP_ONLY: u32 = 2;
pub const PROC_TTY_ONLY: u32 = 3;
pub const PROC_UID_ONLY: u32 = 4;
pub const PROC_RUID_ONLY: u32 = 5;
pub const PROC_PPID_ONLY: u32 = 6;
pub const PROC_KDBG_ONLY: u32 = 7;

/// Exact `x86_64` byte sizes for `PROC_INFO_CALL_PIDINFO` (`callnum = 2`) payloads.
pub const SIZEOF_PROC_BSDINFO: usize = 136;
pub const SIZEOF_PROC_TASKINFO: usize = 96;
pub const SIZEOF_PROC_TASKALLINFO: usize = 232;
pub const SIZEOF_PROC_PIDTHREADINFO: usize = 112;
pub const SIZEOF_PROC_BSDSHORTINFO: usize = 64;
pub const PROC_PIDPATHINFO_MINSIZE: usize = 1024;
pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

/// Authentic `proc_bsdinfo.pbi_flags` bits (`xnu/bsd/sys/proc_info.h` — distinct from `kinfo_proc` `P_*`!).
pub const PROC_FLAG_SYSTEM: u32 = 0x0000_0001;
pub const PROC_FLAG_TRACED: u32 = 0x0000_0002;
pub const PROC_FLAG_INEXIT: u32 = 0x0000_0004;
pub const PROC_FLAG_PPWAIT: u32 = 0x0000_0008;
pub const PROC_FLAG_LP64: u32 = 0x0000_0010;
pub const PROC_FLAG_SLEADER: u32 = 0x0000_0020;
pub const PROC_FLAG_CTTY: u32 = 0x0000_0040;
pub const PROC_FLAG_CONTROLT: u32 = 0x0000_0080;

/// BSD process run state codes (`SIDL=1`, `SRUN=2`, `SSLEEP=3`, `SSTOP=4`, `SZOMB=5`).
pub const BSD_SIDL: u32 = 1;
pub const BSD_SRUN: u32 = 2;
pub const BSD_SSLEEP: u32 = 3;
pub const BSD_SSTOP: u32 = 4;
pub const BSD_SZOMB: u32 = 5;

/// Exact byte offsets in `struct proc_bsdinfo` (`136` bytes).
pub const PBI_OFF_FLAGS: usize = 0;
pub const PBI_OFF_STATUS: usize = 4;
pub const PBI_OFF_XSTATUS: usize = 8;
pub const PBI_OFF_PID: usize = 12;
pub const PBI_OFF_PPID: usize = 16;
pub const PBI_OFF_UID: usize = 20;
pub const PBI_OFF_GID: usize = 24;
pub const PBI_OFF_RUID: usize = 28;
pub const PBI_OFF_RGID: usize = 32;
pub const PBI_OFF_SVUID: usize = 36;
pub const PBI_OFF_SVGID: usize = 40;
pub const PBI_OFF_COMM: usize = 48;
pub const PBI_OFF_NAME: usize = 64;
pub const PBI_OFF_NFILES: usize = 96;
pub const PBI_OFF_PGID: usize = 100;
pub const PBI_OFF_PJOBC: usize = 104;
pub const PBI_OFF_E_TDEV: usize = 108;
pub const PBI_OFF_E_TPGID: usize = 112;
pub const PBI_OFF_NICE: usize = 116;
pub const PBI_OFF_START_TVSEC: usize = 120;
pub const PBI_OFF_START_TVUSEC: usize = 128;

/// Exact byte offsets in `struct proc_taskinfo` (`96` bytes).
pub const PTI_OFF_VIRTUAL_SIZE: usize = 0;
pub const PTI_OFF_RESIDENT_SIZE: usize = 8;
pub const PTI_OFF_TOTAL_USER: usize = 16;
pub const PTI_OFF_TOTAL_SYSTEM: usize = 24;
pub const PTI_OFF_THREADS_USER: usize = 32;
pub const PTI_OFF_THREADS_SYSTEM: usize = 40;
pub const PTI_OFF_POLICY: usize = 48;
pub const PTI_OFF_FAULTS: usize = 52;
pub const PTI_OFF_PAGEINS: usize = 56;
pub const PTI_OFF_COW_FAULTS: usize = 60;
pub const PTI_OFF_MESSAGES_SENT: usize = 64;
pub const PTI_OFF_MESSAGES_RECEIVED: usize = 68;
pub const PTI_OFF_SYSCALLS_MACH: usize = 72;
pub const PTI_OFF_SYSCALLS_UNIX: usize = 76;
pub const PTI_OFF_CSW: usize = 80;
pub const PTI_OFF_THREADNUM: usize = 84;
pub const PTI_OFF_NUMRUNNING: usize = 88;
pub const PTI_OFF_PRIORITY: usize = 92;

// ============================================================================
// 4. BSD `sysctl` (`xnu-12377.121.6/bsd/sys/sysctl.h` Complete MIB Constants)
// ============================================================================

pub const CTL_MAXNAME: usize = 12;

// `CTLTYPE_*` (`sysctl_oid.oid_kind` type mask)
pub const CTLTYPE_MASK: u32 = 0x0000_000f;
pub const CTLTYPE_NODE: u32 = 1;
pub const CTLTYPE_INT: u32 = 2;
pub const CTLTYPE_STRING: u32 = 3;
pub const CTLTYPE_QUAD: u32 = 4;
pub const CTLTYPE_OPAQUE: u32 = 5;
pub const CTLTYPE_STRUCT: u32 = CTLTYPE_OPAQUE;

// `CTLFLAG_*` (`sysctl_oid.oid_kind` access/behavior flags)
pub const CTLFLAG_RD: u32 = 0x8000_0000;
pub const CTLFLAG_WR: u32 = 0x4000_0000;
pub const CTLFLAG_RW: u32 = CTLFLAG_RD | CTLFLAG_WR;
pub const CTLFLAG_NOLOCK: u32 = 0x2000_0000;
pub const CTLFLAG_ANYBODY: u32 = 0x1000_0000;
pub const CTLFLAG_SECURE: u32 = 0x0800_0000;
pub const CTLFLAG_MASKED: u32 = 0x0400_0000;
pub const CTLFLAG_NOAUTO: u32 = 0x0200_0000;
pub const CTLFLAG_KERN: u32 = 0x0100_0000;
pub const CTLFLAG_LOCKED: u32 = 0x0080_0000;
pub const CTLFLAG_OID2: u32 = 0x0040_0000;
pub const CTLFLAG_PERMANENT: u32 = 0x0020_0000;
pub const CTLFLAG_EXPERIMENT: u32 = 0x0010_0000;
pub const CTLFLAG_LEGACY_EXPERIMENT: u32 = 0x0008_0000;
pub const CTLFLAG_OID_AUTO: u32 = 0x0004_0000;

// Top-level `CTL_*` namespaces (`0..=9`)
pub const CTL_UNSPEC: i32 = 0;
pub const CTL_KERN_DARWIN: i32 = 1;
pub const CTL_VM_DARWIN: i32 = 2;
pub const CTL_VFS_DARWIN: i32 = 3;
pub const CTL_NET_DARWIN: i32 = 4;
pub const CTL_DEBUG_DARWIN: i32 = 5;
pub const CTL_HW_DARWIN: i32 = 6;
pub const CTL_MACHDEP_DARWIN: i32 = 7;
pub const CTL_USER_DARWIN: i32 = 8;
pub const CTL_MAXID_DARWIN: i32 = 9;

// Complete `KERN_*` MIB identifiers (`1..=72`, gaps at 39/41/55/67 match XNU)
pub const KERN_OSTYPE_DARWIN: i32 = 1;
pub const KERN_OSRELEASE_DARWIN: i32 = 2;
pub const KERN_OSREV_DARWIN: i32 = 3;
pub const KERN_VERSION_DARWIN: i32 = 4;
pub const KERN_MAXVNODES_DARWIN: i32 = 5;
pub const KERN_MAXPROC_DARWIN: i32 = 6;
pub const KERN_MAXFILES_DARWIN: i32 = 7;
pub const KERN_ARGMAX_DARWIN: i32 = 8;
pub const KERN_SECURELVL_DARWIN: i32 = 9;
pub const KERN_HOSTNAME_DARWIN: i32 = 10;
pub const KERN_HOSTID_DARWIN: i32 = 11;
pub const KERN_CLOCKRATE_DARWIN: i32 = 12;
pub const KERN_VNODE_DARWIN: i32 = 13;
pub const KERN_PROC_DARWIN: i32 = 14;
pub const KERN_FILE_DARWIN: i32 = 15;
pub const KERN_PROF_DARWIN: i32 = 16;
pub const KERN_POSIX1_DARWIN: i32 = 17;
pub const KERN_NGROUPS_DARWIN: i32 = 18;
pub const KERN_JOB_CONTROL_DARWIN: i32 = 19;
pub const KERN_SAVED_IDS_DARWIN: i32 = 20;
pub const KERN_BOOTTIME_DARWIN: i32 = 21;
pub const KERN_NISDOMAINNAME_DARWIN: i32 = 22;
pub const KERN_MAXPARTITIONS_DARWIN: i32 = 23;
pub const KERN_KDEBUG_DARWIN: i32 = 24;
pub const KERN_UPDATEINTERVAL_DARWIN: i32 = 25;
pub const KERN_OSRELDATE_DARWIN: i32 = 26;
pub const KERN_NTP_PLL_DARWIN: i32 = 27;
pub const KERN_BOOTFILE_DARWIN: i32 = 28;
pub const KERN_MAXFILESPERPROC_DARWIN: i32 = 29;
pub const KERN_MAXPROCPERUID_DARWIN: i32 = 30;
pub const KERN_DUMPDEV_DARWIN: i32 = 31;
pub const KERN_IPC_DARWIN: i32 = 32;
pub const KERN_DUMMY_DARWIN: i32 = 33;
pub const KERN_PS_STRINGS_DARWIN: i32 = 34;
pub const KERN_USRSTACK32_DARWIN: i32 = 35;
pub const KERN_LOGSIGEXIT_DARWIN: i32 = 36;
pub const KERN_SYMFILE_DARWIN: i32 = 37;
pub const KERN_PROCARGS_DARWIN: i32 = 38;
pub const KERN_NETBOOT_DARWIN: i32 = 40;
pub const KERN_SYSV_DARWIN: i32 = 42;
pub const KERN_AFFINITY_DARWIN: i32 = 43;
pub const KERN_TRANSLATE_DARWIN: i32 = 44;
pub const KERN_EXEC_DARWIN: i32 = 45;
pub const KERN_AIOMAX_DARWIN: i32 = 46;
pub const KERN_AIOPROCMAX_DARWIN: i32 = 47;
pub const KERN_AIOTHREADS_DARWIN: i32 = 48;
pub const KERN_PROCARGS2_DARWIN: i32 = 49;
pub const KERN_COREFILE_DARWIN: i32 = 50;
pub const KERN_COREDUMP_DARWIN: i32 = 51;
pub const KERN_SUGID_COREDUMP_DARWIN: i32 = 52;
pub const KERN_PROCDELAYTERM_DARWIN: i32 = 53;
pub const KERN_SHREG_PRIVATIZABLE_DARWIN: i32 = 54;
pub const KERN_LOW_PRI_WINDOW_DARWIN: i32 = 56;
pub const KERN_LOW_PRI_DELAY_DARWIN: i32 = 57;
pub const KERN_POSIX_DARWIN: i32 = 58;
pub const KERN_USRSTACK64_DARWIN: i32 = 59;
pub const KERN_NX_PROTECTION_DARWIN: i32 = 60;
pub const KERN_TFP_DARWIN: i32 = 61;
pub const KERN_PROCNAME_DARWIN: i32 = 62;
pub const KERN_THALTSTACK_DARWIN: i32 = 63;
pub const KERN_SPECULATIVE_READS_DARWIN: i32 = 64;
pub const KERN_OSVERSION_DARWIN: i32 = 65;
pub const KERN_SAFEBOOT_DARWIN: i32 = 66;
pub const KERN_RAGEVNODE_DARWIN: i32 = 68;
pub const KERN_TTY_DARWIN: i32 = 69;
pub const KERN_CHECKOPENEVT_DARWIN: i32 = 70;
pub const KERN_THREADNAME_DARWIN: i32 = 71;
pub const KERN_MAXID_DARWIN: i32 = 72;

pub const KERN_PROC_ALL: i32 = 0;
pub const KERN_PROC_PID: i32 = 1;
pub const KERN_PROC_PGRP: i32 = 2;
pub const KERN_PROC_SESSION: i32 = 3;
pub const KERN_PROC_TTY: i32 = 4;
pub const KERN_PROC_UID: i32 = 5;
pub const KERN_PROC_RUID: i32 = 6;
pub const KERN_PROC_LCID: i32 = 7;

// Complete `VM_*` MIB identifiers (`1..=6`)
pub const VM_METER_DARWIN: i32 = 1;
pub const VM_LOADAVG_DARWIN: i32 = 2;
pub const VM_MACHFACTOR_DARWIN: i32 = 4;
pub const VM_SWAPUSAGE_DARWIN: i32 = 5;
pub const VM_MAXID_DARWIN: i32 = 6;

// Complete `HW_*` MIB identifiers (`1..=28`)
pub const HW_MACHINE_DARWIN: i32 = 1;
pub const HW_MODEL_DARWIN: i32 = 2;
pub const HW_NCPU_DARWIN: i32 = 3;
pub const HW_BYTEORDER_DARWIN: i32 = 4;
pub const HW_PHYSMEM_DARWIN: i32 = 5;
pub const HW_USERMEM_DARWIN: i32 = 6;
pub const HW_PAGESIZE_DARWIN: i32 = 7;
pub const HW_DISKNAMES_DARWIN: i32 = 8;
pub const HW_DISKSTATS_DARWIN: i32 = 9;
pub const HW_EPOCH_DARWIN: i32 = 10;
pub const HW_FLOATINGPT_DARWIN: i32 = 11;
pub const HW_MACHINE_ARCH_DARWIN: i32 = 12;
pub const HW_VECTORUNIT_DARWIN: i32 = 13;
pub const HW_BUS_FREQ_DARWIN: i32 = 14;
pub const HW_CPU_FREQ_DARWIN: i32 = 15;
pub const HW_CACHELINE_DARWIN: i32 = 16;
pub const HW_L1ICACHESIZE_DARWIN: i32 = 17;
pub const HW_L1DCACHESIZE_DARWIN: i32 = 18;
pub const HW_L2SETTINGS_DARWIN: i32 = 19;
pub const HW_L2CACHESIZE_DARWIN: i32 = 20;
pub const HW_L3SETTINGS_DARWIN: i32 = 21;
pub const HW_L3CACHESIZE_DARWIN: i32 = 22;
pub const HW_TB_FREQ_DARWIN: i32 = 23;
pub const HW_MEMSIZE_DARWIN: i32 = 24;
pub const HW_AVAILCPU_DARWIN: i32 = 25;
pub const HW_TARGET_DARWIN: i32 = 26;
pub const HW_PRODUCT_DARWIN: i32 = 27;
pub const HW_MAXID_DARWIN: i32 = 28;

// Complete `USER_*` MIB identifiers (`1..=21`)
pub const USER_CS_PATH_DARWIN: i32 = 1;
pub const USER_BC_BASE_MAX_DARWIN: i32 = 2;
pub const USER_BC_DIM_MAX_DARWIN: i32 = 3;
pub const USER_BC_SCALE_MAX_DARWIN: i32 = 4;
pub const USER_BC_STRING_MAX_DARWIN: i32 = 5;
pub const USER_COLL_WEIGHTS_MAX_DARWIN: i32 = 6;
pub const USER_EXPR_NEST_MAX_DARWIN: i32 = 7;
pub const USER_LINE_MAX_DARWIN: i32 = 8;
pub const USER_RE_DUP_MAX_DARWIN: i32 = 9;
pub const USER_POSIX2_VERSION_DARWIN: i32 = 10;
pub const USER_POSIX2_C_BIND_DARWIN: i32 = 11;
pub const USER_POSIX2_C_DEV_DARWIN: i32 = 12;
pub const USER_POSIX2_CHAR_TERM_DARWIN: i32 = 13;
pub const USER_POSIX2_FORT_DEV_DARWIN: i32 = 14;
pub const USER_POSIX2_FORT_RUN_DARWIN: i32 = 15;
pub const USER_POSIX2_LOCALEDEF_DARWIN: i32 = 16;
pub const USER_POSIX2_SW_DEV_DARWIN: i32 = 17;
pub const USER_POSIX2_UPE_DARWIN: i32 = 18;
pub const USER_STREAM_MAX_DARWIN: i32 = 19;
pub const USER_TZNAME_MAX_DARWIN: i32 = 20;
pub const USER_MAXID_DARWIN: i32 = 21;

pub const SIZEOF_DARWIN_LOADAVG: usize = 24;
pub const SIZEOF_DARWIN_XSW_USAGE: usize = 32;
pub const DARWIN_LOADAVG_FSCALE: u64 = 2048;

/// Exact `x86_64` LP64 `sizeof(struct kinfo_proc)` (`648` = `0x288` bytes: `296B extern_proc + 352B eproc`).
pub const SIZEOF_KINFO_PROC_X86_64: usize = 648;

/// `extern_proc.p_flag` bit definitions (`xnu/bsd/sys/proc.h`).
pub const P_ADVLOCK: u32 = 0x0000_0001;
pub const P_CONTROLT: u32 = 0x0000_0002;
pub const P_LP64: u32 = 0x0000_0004;
pub const P_NOCLDSTOP: u32 = 0x0000_0008;
pub const P_PPWAIT: u32 = 0x0000_0010;
pub const P_PROFIL: u32 = 0x0000_0020;
pub const P_SUGID: u32 = 0x0000_0100;
pub const P_SYSTEM: u32 = 0x0000_0200;
pub const P_TRACED: u32 = 0x0000_0800;
pub const P_EXEC: u32 = 0x0000_4000;

/// `eproc.e_flag` bit definitions (`xnu/bsd/sys/sysctl.h`).
pub const EPROC_CTTY: i32 = 0x01;
pub const EPROC_SLEADER: i32 = 0x02;

/// Exact verified `x86_64` byte offsets in `struct kinfo_proc` (`648` bytes).
pub const KP_OFF_START_SEC: usize = 0x000;
pub const KP_OFF_START_USEC: usize = 0x008;
pub const KP_OFF_P_FLAG: usize = 0x020;
pub const KP_OFF_P_STAT: usize = 0x024;
pub const KP_OFF_P_PID: usize = 0x028;
pub const KP_OFF_P_PRIORITY: usize = 0x0EC;
pub const KP_OFF_P_USRPRI: usize = 0x0ED;
pub const KP_OFF_P_NICE: usize = 0x0EE;
pub const KP_OFF_P_COMM: usize = 0x0F3;
pub const KP_OFF_P_PGRP_PTR: usize = 0x108;
pub const KP_OFF_E_PADDR: usize = 0x128;
pub const KP_OFF_E_SESS: usize = 0x130;
pub const KP_OFF_E_PCRED_PC_UCRED: usize = 0x180;
pub const KP_OFF_E_PCRED_RUID: usize = 0x188;
pub const KP_OFF_E_PCRED_SVUID: usize = 0x18C;
pub const KP_OFF_E_PCRED_RGID: usize = 0x190;
pub const KP_OFF_E_PCRED_SVGID: usize = 0x194;
pub const KP_OFF_E_PCRED_REFCNT: usize = 0x198;
pub const KP_OFF_E_UCRED_REF: usize = 0x1A0;
pub const KP_OFF_E_UCRED_UID: usize = 0x1A4;
pub const KP_OFF_E_UCRED_NGROUPS: usize = 0x1A8;
pub const KP_OFF_E_UCRED_GROUPS0: usize = 0x1AC;
pub const KP_OFF_E_VM_REFCNT: usize = 0x1F0;
pub const KP_OFF_E_VM_RSSIZE: usize = 0x200;
pub const KP_OFF_E_PPID: usize = 0x230;
pub const KP_OFF_E_PGID: usize = 0x234;
pub const KP_OFF_E_JOBC: usize = 0x238;
pub const KP_OFF_E_TDEV: usize = 0x23C;
pub const KP_OFF_E_TPGID: usize = 0x240;
pub const KP_OFF_E_TSESS: usize = 0x248;
pub const KP_OFF_E_WMESG: usize = 0x250;
pub const KP_OFF_E_FLAG: usize = 0x264;
pub const KP_OFF_E_LOGIN: usize = 0x268;

// ============================================================================
// 5. TTY `TIOCGWINSZ` Safe Default Geometry & Device Numbers
// ============================================================================

/// Darwin `_IOR('t', 104, struct winsize)` (`8` bytes: `ws_row, ws_col, ws_xpixel, ws_ypixel`).
pub const TIOCGWINSZ_DARWIN: u64 = 0x4008_7468;
pub const SIZEOF_DARWIN_WINSIZE: usize = 8;
pub const DEFAULT_TTY_WS_ROW: u16 = 25;
pub const DEFAULT_TTY_WS_COL: u16 = 80;

/// Darwin `makedev(16, 0)` for `/dev/ttys000` (`major = 16`, `minor = 0`) & `makedev(0, 0)` for `/dev/console`.
pub const DARWIN_DEV_CONSOLE: u32 = 0x0000_0001;
pub const DARWIN_DEV_TTYS_MAJOR_SHIFT: u32 = 24;
pub const DARWIN_DEV_TTYS_MAJOR: u32 = 16;
pub const DARWIN_NODEV: u32 = 0xFFFF_FFFF;

/// Synthesizes Darwin `dev_t` (`(major << 24) | minor`) for `/dev/ttysNNN`.
#[inline]
pub const fn darwin_pts_dev_t(tty_index: u32) -> u32 {
    (DARWIN_DEV_TTYS_MAJOR << DARWIN_DEV_TTYS_MAJOR_SHIFT) | (tty_index & 0x00FF_FFFF)
}
