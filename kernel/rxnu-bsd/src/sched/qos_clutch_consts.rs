//! Stage M64 (`v11.4.0`) & Wave 13 (`M244`) — Darwin Clutch / QoS 6-Band Multi-Core Preemptive
//! Scheduler & Mach `thread_policy` Constants (`xnu/osfmk/kern/sched_clutch.c`, `xnu/osfmk/mach/thread_policy.h`).

/// 6 Darwin Clutch Scheduler Buckets (`0 = Maintenance` .. `5 = User Interactive / Realtime`).
pub const CLUTCH_BAND_COUNT: usize = 6;
pub const CLUTCH_BAND_MAINT: usize = 0;
pub const CLUTCH_BAND_BG: usize = 1;
pub const CLUTCH_BAND_UTIL: usize = 2;
pub const CLUTCH_BAND_LEGACY: usize = 3;
pub const CLUTCH_BAND_UINIT: usize = 4;
pub const CLUTCH_BAND_UI: usize = 5;

/// Per-band time-slice quanta (in LAPIC preemption timer ticks) before CPU-bound priority decay.
pub const CLUTCH_BAND_QUANTUM_TICKS: [u8; CLUTCH_BAND_COUNT] = [
    1, // Band 0: Maintenance (`THREAD_QOS_MAINTENANCE = 1`, base 4)
    2, // Band 1: Background (`THREAD_QOS_BACKGROUND = 2`, base 15)
    3, // Band 2: Utility (`THREAD_QOS_UTILITY = 3`, base 20)
    4, // Band 3: Legacy / Default (`THREAD_QOS_LEGACY = 4`, base 31)
    6, // Band 4: User-Initiated (`THREAD_QOS_USER_INITIATED = 5`, base 37)
    8, // Band 5: User-Interactive / FG (`THREAD_QOS_USER_INTERACTIVE = 6`, base 47..63)
];

/// Maximum temporary CPU-hog priority decay per band (never drops a thread below `1`).
pub const CLUTCH_BAND_MAX_DECAY: [u8; CLUTCH_BAND_COUNT] = [0, 3, 4, 6, 6, 8];
pub const CLUTCH_QUANTUM_DECAY_STEP: u8 = 2;

/// Transient priority boost granted when a thread wakes from voluntary I/O, sleep, or lock wait.
pub const CLUTCH_WAKEUP_INTERACTIVE_BOOST: u8 = 4;

/// Anti-starvation aging threshold: every `CLUTCH_AGING_SKIP_THRESHOLD` skipped dispatches while
/// `Ready` grants `+CLUTCH_AGING_STEP` dynamic priority (up to `CLUTCH_AGING_MAX_BOOST`).
pub const CLUTCH_AGING_SKIP_THRESHOLD: u16 = 6;
pub const CLUTCH_AGING_STEP: u8 = 4;
pub const CLUTCH_AGING_MAX_BOOST: u8 = 28;

/// Wave 13 interactive serial-console (`PID 18` session) & PTY (`ttys`/`pts`) foreground QoS boost:
/// elevates `BASEPRI_DEFAULT` (`31`) CLI shells/tools to `49` (`CLUTCH_BAND_UI`, capped at `52`
/// before CPU-hog decay so realtime `63` and aged background peers `up to 59` never starve).
pub const CLUTCH_CONSOLE_INTERACTIVE_BOOST: i8 = 18;
pub const CLUTCH_CONSOLE_MAX_BASE_PRIO: i32 = 52;

/// Priority demotion applied to lingering `Language Chooser` threads after `Recovery Springboard`
/// becomes active (still eligible for full `+28` anti-starvation aging).
pub const CLUTCH_LINGERING_BOOT_APP_PENALTY: i8 = -12;

/// Minimum priority advantage required for an occupied core to steal a high-QoS waiting peer from
/// another core's runqueue before draining lower-band local tasks.
pub const CLUTCH_REMOTE_STEAL_PRIO_MARGIN: u8 = 8;

/// Maximum interval (`2 ms`) during which redundant `O(N)` speculative wake/workq sweeps are
/// skipped on context switches when `now_ns < min_sleep_deadline_ns` and `SCHED_ASYNC_WAKE_GEN` is unchanged.
pub const SCHED_FAST_WAKE_SWEEP_INTERVAL_NS: u64 = 2_000_000;

// Authoritative XNU Mach `thread_policy_flavor_t` (`xnu/osfmk/mach/thread_policy.h` & `thread_policy_private.h`)
pub const THREAD_EXTENDED_POLICY: u32 = 1;
pub const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
pub const THREAD_PRECEDENCE_POLICY: u32 = 3;
pub const THREAD_AFFINITY_POLICY: u32 = 4;
pub const THREAD_BACKGROUND_POLICY: u32 = 5;
pub const THREAD_LATENCY_QOS_POLICY: u32 = 7;
pub const THREAD_THROUGHPUT_QOS_POLICY: u32 = 8;
pub const THREAD_QOS_POLICY: u32 = 9;

pub const THREAD_BACKGROUND_POLICY_DARWIN_BG: i32 = 0x1000;
pub const THREAD_QOS_MIN_TIER_IMPORTANCE: i32 = -15;
