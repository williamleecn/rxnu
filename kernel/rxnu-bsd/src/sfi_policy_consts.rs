//! Stage M77 (`v14.2.0`) — Darwin Selective Forced Idle (`xnu/bsd/sys/sfi.h`, `#456 sfi_ctl`,
//! `#457 sfi_pidctl`), SFI Class Identifiers (`xnu/osfmk/mach/sfi_class.h`), & Mach `task_policy`
//! Per-PID QoS Ceiling Constants (`xnu/osfmk/mach/task_policy.h`, `task_policy_private.h`).

/// BSD syscall numbers (`xnu/bsd/kern/syscalls.master`).
pub const SYS_SFI_CTL_NUM: u32 = 456;
pub const SYS_SFI_PIDCTL_NUM: u32 = 457;

/// `#456 sfi_ctl` operation codes (`xnu/bsd/sys/sfi.h`).
pub const SFI_CTL_OPERATION_SFI_SET_WINDOW: u32 = 0x0000_0001;
pub const SFI_CTL_OPERATION_SFI_GET_WINDOW: u32 = 0x0000_0002;
pub const SFI_CTL_OPERATION_SET_CLASS_OFFTIME: u32 = 0x0000_0003;
pub const SFI_CTL_OPERATION_GET_CLASS_OFFTIME: u32 = 0x0000_0004;

/// `#457 sfi_pidctl` operation codes (`xnu/bsd/sys/sfi.h`).
pub const SFI_PIDCTL_OPERATION_PID_SET_FLAGS: u32 = 0x0000_0001;
pub const SFI_PIDCTL_OPERATION_PID_GET_FLAGS: u32 = 0x0000_0002;

/// `#457 sfi_pidctl` per-process managed state flags (`xnu/bsd/sys/sfi.h`).
pub const SFI_PROCESS_SET_MANAGED: u32 = 0x0000_0001;
pub const SFI_PROCESS_SET_UNMANAGED: u32 = 0x0000_0002;
pub const SFI_PROCESS_SET_MANAGED_MASK: u32 = 0x0000_0003;

/// Darwin Selective Forced Idle class identifiers (`sfi_class_id_t`, `xnu/osfmk/mach/sfi_class.h`).
pub const SFI_CLASS_UNSPECIFIED: u32 = 0x0000_0000;
pub const SFI_CLASS_MAINTENANCE: u32 = 0x0000_0001;
pub const SFI_CLASS_DARWIN_BG: u32 = 0x0000_0001;
pub const SFI_CLASS_APP_NAP: u32 = 0x0000_0002;
pub const SFI_CLASS_MANAGED_FOCAL: u32 = 0x0000_0003;
pub const SFI_CLASS_MANAGED_NONFOCAL: u32 = 0x0000_0004;
pub const SFI_CLASS_LEGACY_FOCAL: u32 = 0x0000_0005;
pub const SFI_CLASS_LEGACY_NONFOCAL: u32 = 0x0000_0006;
pub const SFI_CLASS_DEFAULT_FOCAL: u32 = 0x0000_0007;
pub const SFI_CLASS_DEFAULT_NONFOCAL: u32 = 0x0000_0008;
pub const SFI_CLASS_DEFAULT: u32 = 0x0000_0009;
pub const SFI_CLASS_LEGACY: u32 = 0x0000_000A;
pub const SFI_CLASS_USER_INITIATED_FOCAL: u32 = 0x0000_000B;
pub const SFI_CLASS_USER_INITIATED_NONFOCAL: u32 = 0x0000_000C;
pub const SFI_CLASS_USER_INITIATED: u32 = 0x0000_000D;
pub const SFI_CLASS_UTILITY: u32 = 0x0000_000E;
pub const SFI_CLASS_USER_INTERACTIVE_FOCAL: u32 = 0x0000_000F;
pub const SFI_CLASS_KERNEL: u32 = 0x0000_0010;
pub const SFI_CLASS_OPTED_OUT: u32 = 0x0000_0011;
pub const MAX_SFI_CLASS_ID: usize = 0x12;

/// SFI duty-cycle window and per-class off-time microsecond limits (`xnu/osfmk/kern/sfi.c`).
pub const MIN_SFI_WINDOW_USEC: u64 = 100;
pub const MIN_SFI_OFFTIME_USEC: u64 = 100;
pub const MAX_SFI_WINDOW_USEC: u64 = 10_000_000;
pub const SFI_FULL_DUTY_PERMILLE: u32 = 1_000;

/// Mach `task_policy` flavor constants (`xnu/osfmk/mach/task_policy.h` & `task_policy_private.h`).
pub const TASK_CATEGORY_POLICY: u32 = 1;
pub const TASK_SUPPRESSION_POLICY: u32 = 3;
pub const TASK_POLICY_STATE: u32 = 4;
pub const TASK_BASE_QOS_POLICY: u32 = 8;
pub const TASK_OVERRIDE_QOS_POLICY: u32 = 9;
pub const TASK_LATENCY_QOS_POLICY: u32 = 10;
pub const TASK_THROUGHPUT_QOS_POLICY: u32 = 11;

/// Mach `task_role_t` values for `TASK_CATEGORY_POLICY` (`xnu/osfmk/mach/task_policy.h`).
pub const TASK_RENICED: i32 = -1;
pub const TASK_UNSPECIFIED: i32 = 0;
pub const TASK_FOREGROUND_APPLICATION: i32 = 1;
pub const TASK_BACKGROUND_APPLICATION: i32 = 2;
pub const TASK_CONTROL_APPLICATION: i32 = 3;
pub const TASK_GRAPHICS_SERVER: i32 = 4;
pub const TASK_THROTTLE_APPLICATION: i32 = 5;
pub const TASK_NONUI_APPLICATION: i32 = 6;
pub const TASK_DEFAULT_APPLICATION: i32 = 7;

/// Mach `task_suppression_policy` & `task_policy_state` wire layout constants.
pub const TASK_SUPPRESSION_POLICY_DEFAULT_WORDS: usize = 8;
pub const TASK_SUPPRESSION_POLICY_MAX_WORDS: usize = 16;

pub const TASK_POLICY_STATE_FLAG_DARWIN_BG: i32 = 1 << 0;
pub const TASK_POLICY_STATE_FLAG_APP_NAP: i32 = 1 << 1;
pub const TASK_POLICY_STATE_FLAG_SFI_MANAGED: i32 = 1 << 2;

/// Darwin `LATENCY_QOS_TIER_*` / `THROUGHPUT_QOS_TIER_*` (`0x00FF_0000..=0x00FF_0005`) prefix mask.
pub const LATENCY_OR_THROUGHPUT_QOS_TIER_PREFIX_MASK: i32 = 0x00FF_FF00;
pub const LATENCY_OR_THROUGHPUT_QOS_TIER_PREFIX: i32 = 0x00FF_0000;

/// `sysctl kern.sfi_policy_summary` (`[CTL_KERN = 1, KERN_SFI_POLICY_SUMMARY_OID = 158]`).
pub const KERN_SFI_POLICY_SUMMARY_OID: i32 = 158;
