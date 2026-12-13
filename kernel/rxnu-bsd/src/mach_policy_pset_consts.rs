#![forbid(unsafe_code)]

//! Stage M122 (`v23.2.0`, Phase XXV) — Darwin Mach Task Policy (`MIG 3420 task_policy_set`,
//! `MIG 3421 task_policy_get`), Purgable VM Accounting (`MIG 3437 task_purgable_info`),
//! Processor-Set Task Flavor Access (`MIG 4010 processor_set_tasks_with_flavor`),
//! Extended `_kernelrpc` & Clock Mach Traps (`Trap #17 _kernelrpc_mach_port_get_set_status_trap`,
//! `Trap #51 thread_destruct_special_reply_port`, `Trap #62 clock_sleep_trap`), &
//! `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) ABI Constants & Wire Types.

use rxnu_mach::KernReturn;

/// Raw x86_64 Mach syscall number for `Trap -17` (`_kernelrpc_mach_port_get_set_status_trap`).
pub const MACH_TRAP_PORT_GET_SET_STATUS_RAW: u64 = 0x0100_0011;

/// Raw x86_64 Mach syscall number for `Trap -51` (`thread_destruct_special_reply_port`).
pub const MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW: u64 = 0x0100_0033;

/// Raw x86_64 Mach syscall number for `Trap -62` (`clock_sleep_trap`).
pub const MACH_TRAP_CLOCK_SLEEP_RAW: u64 = 0x0100_003E;

/// Decoded Mach trap index (`17`) for `_kernelrpc_mach_port_get_set_status_trap`.
pub const MACH_TRAP_PORT_GET_SET_STATUS_NUM: u32 = 17;

/// Decoded Mach trap index (`51`) for `thread_destruct_special_reply_port`.
pub const MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_NUM: u32 = 51;

/// Decoded Mach trap index (`62`) for `clock_sleep_trap`.
pub const MACH_TRAP_CLOCK_SLEEP_NUM: u32 = 62;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_policy_pset_summary` (`[1, 203]`).
pub const KERN_MACH_POLICY_PSET_SUMMARY_OID: i32 = 203;

/// Alias for `sysctl [1, 203]` (`CTL_KERN` leaf OID `203`).
pub const CTL_KERN_MACH_POLICY_PSET_SUMMARY: i32 = KERN_MACH_POLICY_PSET_SUMMARY_OID;

/// Canonical `KernReturn` returned when `processor_set_tasks_with_flavor` (`MIG 4010`) lacks
/// processor-set control privilege (`KernReturn::NoAccess`).
pub const KERN_POLICY_CAP_DENIED: KernReturn = KernReturn::NoAccess;

/// Mach `task` subsystem MIG routine ID `3420` (`task_policy_set`).
pub const MIG_TASK_POLICY_SET: u32 = 3420;

/// Mach `task` subsystem MIG routine ID `3421` (`task_policy_get`).
pub const MIG_TASK_POLICY_GET: u32 = 3421;

/// Mach `task` subsystem MIG routine ID `3437` (`task_purgable_info`).
pub const MIG_TASK_PURGABLE_INFO: u32 = 3437;

/// Mach `processor_set` subsystem MIG routine ID `4010` (`processor_set_tasks_with_flavor`).
pub const MIG_PSET_TASKS_WITH_FLAVOR: u32 = 4010;

/// `osfmk/mach/task_policy.h`: `TASK_CATEGORY_POLICY` (`1`).
pub const TASK_CATEGORY_POLICY: u32 = 1;

/// `osfmk/mach/task_policy.h`: `TASK_SUPPRESSION_POLICY` (`3`).
pub const TASK_SUPPRESSION_POLICY: u32 = 3;

/// `osfmk/mach/task_policy.h`: `TASK_POLICY_STATE` (`4`, read-only state summary flavor).
pub const TASK_POLICY_STATE: u32 = 4;

/// `osfmk/mach/task_policy.h`: `TASK_BASE_QOS_POLICY` (`8`).
pub const TASK_BASE_QOS_POLICY: u32 = 8;

/// `osfmk/mach/task_policy.h`: `TASK_OVERRIDE_QOS_POLICY` (`9`).
pub const TASK_OVERRIDE_QOS_POLICY: u32 = 9;

/// `osfmk/mach/task_policy.h`: `TASK_LATENCY_QOS_POLICY` (`10`).
pub const TASK_LATENCY_QOS_POLICY: u32 = 10;

/// `osfmk/mach/task_policy.h`: `TASK_THROUGHPUT_QOS_POLICY` (`11`).
pub const TASK_THROUGHPUT_QOS_POLICY: u32 = 11;

/// `task_role_t`: `TASK_UNSPECIFIED` (`0`).
pub const TASK_UNSPECIFIED: u32 = 0;

/// `task_role_t`: `TASK_FOREGROUND_APPLICATION` (`1`).
pub const TASK_FOREGROUND_APPLICATION: u32 = 1;

/// `task_role_t`: `TASK_BACKGROUND_APPLICATION` (`2`).
pub const TASK_BACKGROUND_APPLICATION: u32 = 2;

/// `task_role_t`: `TASK_CONTROL_APPLICATION` (`3`).
pub const TASK_CONTROL_APPLICATION: u32 = 3;

/// `task_role_t`: `TASK_GRAPHICS_SERVER` (`4`).
pub const TASK_GRAPHICS_SERVER: u32 = 4;

/// `task_role_t`: `TASK_THROTTLE_APPLICATION` (`5`).
pub const TASK_THROTTLE_APPLICATION: u32 = 5;

/// `task_role_t`: `TASK_NONUI_APPLICATION` (`6`).
pub const TASK_NONUI_APPLICATION: u32 = 6;

/// `task_role_t`: `TASK_DEFAULT_APPLICATION` (`7`).
pub const TASK_DEFAULT_APPLICATION: u32 = 7;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_UNSPECIFIED` (`0`).
pub const LATENCY_QOS_TIER_UNSPECIFIED: u32 = 0;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_0` (`0xFF0000`).
pub const LATENCY_QOS_TIER_0: u32 = 0x00FF_0000;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_1` (`0xFF0001`).
pub const LATENCY_QOS_TIER_1: u32 = 0x00FF_0001;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_2` (`0xFF0002`).
pub const LATENCY_QOS_TIER_2: u32 = 0x00FF_0002;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_3` (`0xFF0003`).
pub const LATENCY_QOS_TIER_3: u32 = 0x00FF_0003;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_4` (`0xFF0004`).
pub const LATENCY_QOS_TIER_4: u32 = 0x00FF_0004;

/// `task_latency_qos_t`: `LATENCY_QOS_TIER_5` (`0xFF0005`).
pub const LATENCY_QOS_TIER_5: u32 = 0x00FF_0005;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_UNSPECIFIED` (`0`).
pub const THROUGHPUT_QOS_TIER_UNSPECIFIED: u32 = 0;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_0` (`0xFE0000`).
pub const THROUGHPUT_QOS_TIER_0: u32 = 0x00FE_0000;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_1` (`0xFE0001`).
pub const THROUGHPUT_QOS_TIER_1: u32 = 0x00FE_0001;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_2` (`0xFE0002`).
pub const THROUGHPUT_QOS_TIER_2: u32 = 0x00FE_0002;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_3` (`0xFE0003`).
pub const THROUGHPUT_QOS_TIER_3: u32 = 0x00FE_0003;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_4` (`0xFE0004`).
pub const THROUGHPUT_QOS_TIER_4: u32 = 0x00FE_0004;

/// `task_throughput_qos_t`: `THROUGHPUT_QOS_TIER_5` (`0xFE0005`).
pub const THROUGHPUT_QOS_TIER_5: u32 = 0x00FE_0005;

/// `mach_task_flavor_t` (`osfmk/mach/mach_types.h`): full control port (`TASK_FLAVOR_CONTROL = 0`).
pub const TASK_FLAVOR_CONTROL: u32 = 0;

/// `mach_task_flavor_t` (`osfmk/mach/mach_types.h`): read port (`TASK_FLAVOR_READ = 1`).
pub const TASK_FLAVOR_READ: u32 = 1;

/// `mach_task_flavor_t` (`osfmk/mach/mach_types.h`): inspect port (`TASK_FLAVOR_INSPECT = 2`).
pub const TASK_FLAVOR_INSPECT: u32 = 2;

/// `mach_task_flavor_t` (`osfmk/mach/mach_types.h`): name port (`TASK_FLAVOR_NAME = 3`).
pub const TASK_FLAVOR_NAME: u32 = 3;

/// `thread_destruct_special_reply_port_rights_t`: destroy both receive and send rights (`0`).
pub const THREAD_SPECIAL_REPLY_PORT_ALL: u32 = 0;

/// `thread_destruct_special_reply_port_rights_t`: destroy receive right only (`1`).
pub const THREAD_SPECIAL_REPLY_PORT_RECEIVE_ONLY: u32 = 1;

/// `thread_destruct_special_reply_port_rights_t`: destroy send right only (`2`).
pub const THREAD_SPECIAL_REPLY_PORT_SEND_ONLY: u32 = 2;

/// Maximum valid `disposition` accepted by `Trap -51` (`thread_destruct_special_reply_port`).
pub const THREAD_SPECIAL_REPLY_PORT_MAX_DISPOSITION: u32 = 3;

/// `osfmk/mach/clock_types.h`: `TIME_ABSOLUTE` (`0`) sleep flag for `clock_sleep_trap`.
pub const TIME_ABSOLUTE: i32 = 0;

/// `osfmk/mach/clock_types.h`: `TIME_RELATIVE` (`1`) sleep flag for `clock_sleep_trap`.
pub const TIME_RELATIVE: i32 = 1;

/// Nanoseconds per second as signed 32-bit bound (`1_000_000_000`) for `mach_timespec_t::tv_nsec`.
pub const MACH_TIMESPEC_NSEC_MAX: i32 = 1_000_000_000;

/// Nanoseconds per second as `u64` (`1_000_000_000`).
pub const MACH_NSEC_PER_SEC: u64 = 1_000_000_000;

/// Wire byte length of Darwin `mach_timespec_t` (`8` bytes: `tv_sec: u32, tv_nsec: i32`).
pub const MACH_TIMESPEC_WIRE_LEN: usize = 8;

/// Wire byte length of a `u32` `mach_port_name_t` / `mach_msg_type_number_t`.
pub const MACH_U32_WIRE_LEN: usize = 4;

/// Maximum policy `u32` words retained per flavor on a single task.
pub const MAX_TASK_POLICY_WORDS: usize = 16;

/// Number of `u32` words in Darwin `vm_purgable_info_t` (`MIG 3437 task_purgable_info`, `68` words = `272` bytes).
pub const TASK_PURGABLE_INFO_WORDS: usize = 68;

/// Maximum spin window in nanoseconds applied inside `handle_trap_clock_sleep` before returning.
pub const CLOCK_SLEEP_TRAP_MAX_SPIN_NS: u64 = 50_000;

/// 8-byte Darwin `mach_timespec_t` (`osfmk/mach/clock_types.h`) wire codec.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MachTimespecWire {
    pub tv_sec: u32,
    pub tv_nsec: i32,
}

impl MachTimespecWire {
    /// Creates a `MachTimespecWire` from `(tv_sec, tv_nsec)`.
    #[inline]
    pub const fn new(tv_sec: u32, tv_nsec: i32) -> Self {
        Self { tv_sec, tv_nsec }
    }

    /// Converts monotonic nanoseconds into a normalized `MachTimespecWire`.
    #[inline]
    pub const fn from_nanos(ns: u64) -> Self {
        Self {
            tv_sec: (ns / MACH_NSEC_PER_SEC) as u32,
            tv_nsec: (ns % MACH_NSEC_PER_SEC) as i32,
        }
    }

    /// Encodes `self` into an 8-byte little-endian `[tv_sec (4B), tv_nsec (4B)]` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MACH_TIMESPEC_WIRE_LEN] {
        let mut out = [0u8; MACH_TIMESPEC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[4..8].copy_from_slice(&self.tv_nsec.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian slice into `MachTimespecWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MACH_TIMESPEC_WIRE_LEN {
            return None;
        }
        let tv_sec = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let tv_nsec = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Some(Self { tv_sec, tv_nsec })
    }
}

/// Per-task Darwin Mach policy state tracked across `MIG 3420` (`task_policy_set`) and
/// `MIG 3421` (`task_policy_get`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TaskPolicyRecord {
    pub category_role: u32,
    pub suppressed: bool,
    pub base_qos: u32,
    pub latency_qos: u32,
    pub throughput_qos: u32,
}
