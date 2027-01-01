#![forbid(unsafe_code)]

//! Stage M128 (`v24.3.0`, Phase XXVI) — Darwin Mach Realtime Deadline & Affinity Policies
//! (`MIG 3616..3624` `thread_policy` / `thread_policy_set` / `thread_policy_get` /
//! `thread_set_policy`: `THREAD_TIME_CONSTRAINT_POLICY` Band `97` EDF, `THREAD_AFFINITY_POLICY`
//! 4-Core L2/L3 Cache Tags, `THREAD_PRECEDENCE_POLICY`, `THREAD_EXTENDED_POLICY`),
//! `os_workgroup` / `thread_group` Frame Interval Lifecycle, &
//! `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`) ABI Constants & Wire Types.

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`).
pub const KERN_THREAD_RT_WORKGROUP_SUMMARY_OID: i32 = 209;

/// Alias for `sysctl [1, 209]` (`CTL_KERN` leaf OID `209`).
pub const CTL_KERN_THREAD_RT_WORKGROUP_SUMMARY: i32 = KERN_THREAD_RT_WORKGROUP_SUMMARY_OID;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3616` (`thread_policy`).
pub const MIG_THREAD_POLICY: u32 = 3616;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3617` (`thread_policy_set`).
pub const MIG_THREAD_POLICY_SET: u32 = 3617;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3618` (`thread_policy_get`).
pub const MIG_THREAD_POLICY_GET: u32 = 3618;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3619` (`thread_sample`).
pub const MIG_THREAD_SAMPLE: u32 = 3619;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3620` (`etap_trace_thread`).
pub const MIG_ETAP_TRACE_THREAD: u32 = 3620;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3621` (`thread_assign`).
pub const MIG_THREAD_ASSIGN: u32 = 3621;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3622` (`thread_assign_default`).
pub const MIG_THREAD_ASSIGN_DEFAULT: u32 = 3622;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3623` (`thread_get_assignment`).
pub const MIG_THREAD_GET_ASSIGNMENT: u32 = 3623;

/// Mach `thread_act` subsystem (`osfmk/mach/thread_act.defs`) MIG routine ID `3624` (`thread_set_policy`).
pub const MIG_THREAD_SET_POLICY: u32 = 3624;

/// `osfmk/mach/thread_policy.h`: `THREAD_EXTENDED_POLICY` (`1`, `timeshare: boolean_t`, 1 `u32` word).
pub const THREAD_EXTENDED_POLICY: u32 = 1;

/// `osfmk/mach/thread_policy.h`: `THREAD_TIME_CONSTRAINT_POLICY` (`2`, `period, computation, constraint, preemptible`, 4 `u32` words).
pub const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;

/// `osfmk/mach/thread_policy.h`: `THREAD_PRECEDENCE_POLICY` (`3`, `importance: integer_t`, 1 `u32` word).
pub const THREAD_PRECEDENCE_POLICY: u32 = 3;

/// `osfmk/mach/thread_policy.h`: `THREAD_AFFINITY_POLICY` (`4`, `affinity_tag: integer_t`, 1 `u32` word).
pub const THREAD_AFFINITY_POLICY: u32 = 4;

/// `osfmk/mach/thread_policy.h`: `THREAD_BACKGROUND_POLICY` (`5`).
pub const THREAD_BACKGROUND_POLICY: u32 = 5;

/// `osfmk/mach/thread_policy.h`: `THREAD_IOPOLICY` (`6`).
pub const THREAD_IOPOLICY: u32 = 6;

/// `osfmk/mach/thread_policy.h`: `THREAD_POLICY_STATE` (`7`).
pub const THREAD_POLICY_STATE: u32 = 7;

/// Legacy Stage M128 alias (`8`); canonical XNU `thread_policy.h` value is `THREAD_QOS_POLICY_XNU` (`9`).
pub const THREAD_QOS_POLICY: u32 = 8;

/// Legacy Stage M128 alias (`9`) retained for `m128_thread_rt_workgroup_tests`.
/// Canonical XNU `thread_policy.h` value is `THREAD_THROUGHPUT_QOS_POLICY_XNU` (`8`).
pub const THREAD_THROUGHPUT_QOS_POLICY: u32 = 9;

/// Legacy Stage M128 alias (`10`) retained for `m128_thread_rt_workgroup_tests`.
/// Canonical XNU `thread_policy.h` value is `THREAD_LATENCY_QOS_POLICY_XNU` (`7`).
pub const THREAD_LATENCY_QOS_POLICY: u32 = 10;

/// Canonical XNU `osfmk/mach/thread_policy.h` value `7` (`THREAD_LATENCY_QOS_POLICY`).
pub const THREAD_LATENCY_QOS_POLICY_XNU: u32 = 7;

/// Canonical XNU `osfmk/mach/thread_policy.h` value `8` (`THREAD_THROUGHPUT_QOS_POLICY`).
pub const THREAD_THROUGHPUT_QOS_POLICY_XNU: u32 = 8;

/// Canonical XNU `osfmk/mach/thread_policy.h` value `9` (`THREAD_QOS_POLICY`, matching `qos_clutch_consts.rs`).
pub const THREAD_QOS_POLICY_XNU: u32 = 9;

/// Word count (`1`) for `THREAD_EXTENDED_POLICY`.
pub const THREAD_EXTENDED_POLICY_COUNT: usize = 1;

/// Word count (`4`) for `THREAD_TIME_CONSTRAINT_POLICY`.
pub const THREAD_TIME_CONSTRAINT_POLICY_COUNT: usize = 4;

/// Word count (`1`) for `THREAD_PRECEDENCE_POLICY`.
pub const THREAD_PRECEDENCE_POLICY_COUNT: usize = 1;

/// Word count (`1`) for `THREAD_AFFINITY_POLICY`.
pub const THREAD_AFFINITY_POLICY_COUNT: usize = 1;

/// Word count (`1`) for `THREAD_THROUGHPUT_QOS_POLICY` and `THREAD_LATENCY_QOS_POLICY`.
pub const THREAD_QOS_TIER_POLICY_COUNT: usize = 1;

/// `osfmk/mach/thread_policy.h`: `THREAD_AFFINITY_TAG_NULL` (`0`, clears cache affinity tag).
pub const THREAD_AFFINITY_TAG_NULL: u32 = 0;

/// Number of SMP logical CPU cores (`4`, `0..=3`) across which non-zero L2/L3 `affinity_tag` values map (`tag % 4`).
pub const THREAD_AFFINITY_SMP_CORES: usize = 4;

/// Default `THREAD_EXTENDED_POLICY` `timeshare` flag (`1` = `TRUE`).
pub const THREAD_EXTENDED_DEFAULT_TIMESHARE: u32 = 1;

/// Minimum valid `THREAD_PRECEDENCE_POLICY` `importance` offset (`-63`).
pub const THREAD_PRECEDENCE_MIN: i32 = -63;

/// Maximum valid `THREAD_PRECEDENCE_POLICY` `importance` offset (`63`).
pub const THREAD_PRECEDENCE_MAX: i32 = 63;

/// XNU Realtime EDF scheduler band base priority (`BASEPRI_RTQUEUES = 97`).
pub const RT_BAND_PRIORITY_BASE: u8 = 97;

/// Minimum admitted `THREAD_TIME_CONSTRAINT_POLICY` `computation` budget (`50_000` ticks = `50 us`).
pub const RT_MIN_COMPUTATION_TICKS: u32 = 50_000;

/// Maximum admitted `THREAD_TIME_CONSTRAINT_POLICY` `computation` budget (`50_000_000` ticks = `50 ms`).
pub const RT_MAX_COMPUTATION_TICKS: u32 = 50_000_000;

/// Maximum admitted realtime duty-cycle percentage (`90`: `computation * 100 <= constraint * 90`)
/// protecting the system from 100% CPU starvation.
pub const RT_MAX_DUTY_CYCLE_PCT: u64 = 90;

/// Reserved null `os_workgroup` / `thread_group` identifier (`0`).
pub const WORKGROUP_ID_NULL: u32 = 0;

/// Minimum valid `os_workgroup` periodic frame interval in nanoseconds (`100_000` ns = `100 us`).
pub const WORKGROUP_MIN_INTERVAL_NS: u64 = 100_000;

/// Default auto-created `os_workgroup` periodic frame interval (`10_000_000` ns = `10 ms` audio/display frame).
pub const WORKGROUP_DEFAULT_INTERVAL_NS: u64 = 10_000_000;

/// Initial monotonic `os_workgroup` `join_token` issued by `join_workgroup_raw` (`1`).
pub const WORKGROUP_INITIAL_JOIN_TOKEN: u64 = 1;

/// `os_workgroup` attribute flag: realtime deadline thread group (`0x01`).
pub const WORKGROUP_ATTR_REALTIME: u32 = 0x0000_0001;

/// `os_workgroup` attribute flag: CoreAudio IO cycle workgroup (`0x02`).
pub const WORKGROUP_ATTR_COREAUDIO: u32 = 0x0000_0002;

/// `os_workgroup` attribute flag: CoreAnimation / display frame workgroup (`0x04`).
pub const WORKGROUP_ATTR_COREANIMATION: u32 = 0x0000_0004;

/// Exact byte size (`24` bytes = `6 * 4`) of `ThreadRtCtlWire` submitted via `sysctl [1, 209]` `newp`/`newlen`.
pub const THREAD_RT_CTL_WIRE_LEN: usize = 24;

/// `ThreadRtCtlWire::op` (`1`): configure Band `97` EDF `THREAD_TIME_CONSTRAINT_POLICY`
/// (`arg0 = period`, `arg1 = computation`, `arg2 = constraint`, `arg3 = preemptible`).
pub const THPOL_OP_SET_RT_CONSTRAINT: u32 = 1;

/// `ThreadRtCtlWire::op` (`2`): configure 4-core L2/L3 cache `THREAD_AFFINITY_POLICY`
/// (`arg0 = affinity_tag`).
pub const THPOL_OP_SET_AFFINITY: u32 = 2;

/// `ThreadRtCtlWire::op` (`3`): join (auto-creating if absent) `os_workgroup` (`arg0 = wg_id`).
pub const THPOL_OP_WORKGROUP_JOIN: u32 = 3;

/// `ThreadRtCtlWire::op` (`4`): leave `os_workgroup`
/// (`arg0 = wg_id`, `arg1 = join_token_lo32`, `arg2 = join_token_hi32`).
pub const THPOL_OP_WORKGROUP_LEAVE: u32 = 4;

/// Validated Darwin `thread_time_constraint_policy_data_t` (`THREAD_TIME_CONSTRAINT_POLICY = 2`)
/// Band `97` EDF deadline specification.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TimeConstraintSpec {
    pub period: u32,
    pub computation: u32,
    pub constraint: u32,
    pub preemptible: bool,
}

impl TimeConstraintSpec {
    /// Constructs a `TimeConstraintSpec` from `(period, computation, constraint, preemptible)`.
    #[inline]
    pub const fn new(period: u32, computation: u32, constraint: u32, preemptible: bool) -> Self {
        Self {
            period,
            computation,
            constraint,
            preemptible,
        }
    }

    /// Converts `self` into the 4-word `u32` Mach policy representation
    /// `[period, computation, constraint, preemptible as u32]`.
    #[inline]
    pub const fn to_words(self) -> [u32; THREAD_TIME_CONSTRAINT_POLICY_COUNT] {
        [
            self.period,
            self.computation,
            self.constraint,
            if self.preemptible { 1 } else { 0 },
        ]
    }

    /// Decodes a `>= 4`-word Mach `THREAD_TIME_CONSTRAINT_POLICY` buffer into `TimeConstraintSpec`.
    #[inline]
    pub fn from_words(words: &[u32]) -> Option<Self> {
        if words.len() < THREAD_TIME_CONSTRAINT_POLICY_COUNT {
            return None;
        }
        Some(Self {
            period: words[0],
            computation: words[1],
            constraint: words[2],
            preemptible: words[3] != 0,
        })
    }
}

/// 24-byte Ring-3 -> Ring-0 control wire submitted via `sysctl kern.thread_rt_workgroup_summary`
/// (`[1, 209]`) `newp`/`newlen` by `/usr/bin/thpolctl`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct ThreadRtCtlWire {
    pub op: u32,
    pub tid: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
}

impl ThreadRtCtlWire {
    /// Wire byte length (`24` bytes).
    pub const WIRE_LEN: usize = THREAD_RT_CTL_WIRE_LEN;

    /// Constructs a `ThreadRtCtlWire` command packet.
    #[inline]
    pub const fn new(op: u32, tid: u32, arg0: u32, arg1: u32, arg2: u32, arg3: u32) -> Self {
        Self {
            op,
            tid,
            arg0,
            arg1,
            arg2,
            arg3,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `[u8; 24]` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; THREAD_RT_CTL_WIRE_LEN] {
        let mut out = [0u8; THREAD_RT_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..20].copy_from_slice(&self.arg2.to_le_bytes());
        out[20..24].copy_from_slice(&self.arg3.to_le_bytes());
        out
    }

    /// Decodes a `>= 24`-byte little-endian slice into `ThreadRtCtlWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < THREAD_RT_CTL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            tid: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            arg0: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            arg1: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            arg2: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            arg3: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}
