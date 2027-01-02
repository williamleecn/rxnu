#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) AST flags, scheduler wait/state/priority primitives,
//! `thread_call` / `timer_call` coalescing constants & deterministic leeway calculator,
//! and `processor_state_t` transition validator.
//!
//! Primary headers verified directly from `xnu-12377.121.6/osfmk/kern/`:
//! - `ast.h`
//! - `sched_prim.h`, `sched.h`, `thread.h`, `kern_types.h`
//! - `thread_call.h`
//! - `timer_call.h`
//! - `processor.h`

// ============================================================================
// osfmk/kern/ast.h — Asynchronous System Trap bitflags
// ============================================================================

pub const AST_NONE: u32 = 0;
pub const AST_ALL: u32 = !AST_NONE;

pub const AST_PREEMPT: u32 = 0x0000_0001;
pub const AST_QUANTUM: u32 = 0x0000_0002;
pub const AST_URGENT: u32 = 0x0000_0004;
pub const AST_HANDOFF: u32 = 0x0000_0008;
pub const AST_YIELD: u32 = 0x0000_0010;
pub const AST_APC: u32 = 0x0000_0020;
pub const AST_LEDGER: u32 = 0x0000_0040;
pub const AST_BSD: u32 = 0x0000_0080;
pub const AST_KPERF: u32 = 0x0000_0100;
pub const AST_MACF: u32 = 0x0000_0200;
pub const AST_RESET_PCS: u32 = 0x0000_0400;
pub const AST_ARCADE: u32 = 0x0000_0800;
pub const AST_MACH_EXCEPTION: u32 = 0x0000_1000;
pub const AST_TELEMETRY: u32 = 0x0000_2000;
// Retired in xnu-12377.121.6:
//   was AST_TELEMETRY_KERNEL = 0x0000_4000
//   was AST_TELEMETRY_PMI    = 0x0000_8000
pub const AST_SFI: u32 = 0x0001_0000;
pub const AST_DTRACE: u32 = 0x0002_0000;
//   was AST_TELEMETRY_IO     = 0x0004_0000
pub const AST_KEVENT: u32 = 0x0008_0000;
pub const AST_REBALANCE: u32 = 0x0010_0000;
//   was AST_UNQUIESCE        = 0x0020_0000
pub const AST_PROC_RESOURCE: u32 = 0x0040_0000;
pub const AST_DEBUG_ASSERT: u32 = 0x0080_0000;
//   was AST_TELEMETRY_MACF   = 0x0100_0000
pub const AST_SYNTHESIZE_MACH: u32 = 0x0200_0000;
pub const AST_LARGE_ENTER_TELEMETRY: u32 = 0x0400_0000;

pub const AST_PREEMPTION: u32 = AST_PREEMPT | AST_QUANTUM | AST_URGENT;
pub const AST_SCHEDULING: u32 = AST_PREEMPTION | AST_YIELD | AST_HANDOFF;
pub const AST_PER_THREAD: u32 = AST_APC
    | AST_BSD
    | AST_MACF
    | AST_RESET_PCS
    | AST_ARCADE
    | AST_LEDGER
    | AST_MACH_EXCEPTION
    | AST_SYNTHESIZE_MACH
    | AST_LARGE_ENTER_TELEMETRY
    | AST_TELEMETRY
    | AST_KEVENT
    | AST_PROC_RESOURCE
    | AST_DEBUG_ASSERT;
pub const AST_LAZY: u32 = AST_DEBUG_ASSERT;

// Sub-bits for AST_KEVENT (`osfmk/kern/ast.h`)
pub const AST_KEVENT_RETURN_TO_KERNEL: u16 = 0x0001;
pub const AST_KEVENT_REDRIVE_THREADREQ: u16 = 0x0002;
pub const AST_KEVENT_WORKQ_QUANTUM_EXPIRED: u16 = 0x0004;

/// Returns `true` if any scheduling/resched AST bit is set in `bits`.
#[inline]
pub const fn ast_needs_resched(bits: u32) -> bool {
    (bits & AST_SCHEDULING) != 0
}

/// Masks `bits` down to the per-thread AST flags preserved across context switches.
#[inline]
pub const fn ast_per_thread_bits(bits: u32) -> u32 {
    bits & AST_PER_THREAD
}

// ============================================================================
// osfmk/kern/thread.h — Thread state & option flags
// ============================================================================

pub const TH_WAIT: u32 = 0x01;
pub const TH_SUSP: u32 = 0x02;
pub const TH_RUN: u32 = 0x04;
pub const TH_UNINT: u32 = 0x08;
pub const TH_TERMINATE: u32 = 0x10;
pub const TH_TERMINATE2: u32 = 0x20;
pub const TH_WAIT_REPORT: u32 = 0x40;
pub const TH_IDLE: u32 = 0x80;

pub const TH_OPT_INTMASK: u32 = 0x0003;
pub const TH_OPT_VMPRIV: u32 = 0x0004;
pub const TH_OPT_SYSTEM_CRITICAL: u32 = 0x0010;
pub const TH_OPT_PROC_CPULIMIT: u32 = 0x0020;
pub const TH_OPT_PRVT_CPULIMIT: u32 = 0x0040;
pub const TH_OPT_IDLE_THREAD: u32 = 0x0080;
pub const TH_OPT_GLOBAL_FORCED_IDLE: u32 = 0x0100;
pub const TH_OPT_SCHED_VM_GROUP: u32 = 0x0200;
pub const TH_OPT_HONOR_QLIMIT: u32 = 0x0400;
pub const TH_OPT_SEND_IMPORTANCE: u32 = 0x0800;
pub const TH_OPT_ZONE_PRIV: u32 = 0x1000;
pub const TH_OPT_IPC_TG_BLOCKED: u32 = 0x2000;
pub const TH_OPT_FORCED_LEDGER: u32 = 0x4000;

// ============================================================================
// osfmk/kern/kern_types.h & sched_prim.h — Wait interruptibility & results
// ============================================================================

pub const THREAD_UNINT: u32 = 0x0000_0000;
pub const THREAD_INTERRUPTIBLE: u32 = 0x0000_0001;
pub const THREAD_ABORTSAFE: u32 = 0x0000_0002;

pub const THREAD_WAITING: i32 = -1;
pub const THREAD_AWAKENED: i32 = 0;
pub const THREAD_TIMED_OUT: i32 = 1;
pub const THREAD_INTERRUPTED: i32 = 2;
pub const THREAD_RESTART: i32 = 3;
pub const THREAD_NOT_WAITING: i32 = 10;

// `sched_options_t` (`osfmk/kern/sched_prim.h`)
pub const SCHED_NONE: u32 = 0x00;
pub const SCHED_TAILQ: u32 = 0x01;
pub const SCHED_HEADQ: u32 = 0x02;
pub const SCHED_PREEMPT: u32 = 0x04;
pub const SCHED_REBALANCE: u32 = 0x08;
pub const SCHED_STIR_POT: u32 = 0x10;
pub const SCHED_CSW: u32 = 0x20;

// ============================================================================
// osfmk/kern/sched.h — Darwin 25 `0..=127` priority bands
// ============================================================================

pub const NRQS_MAX: i32 = 128;
pub const MAXPRI: i32 = NRQS_MAX - 1; // 127
pub const MINPRI: i32 = 0;

pub const BASEPRI_REALTIME: i32 = MAXPRI - (NRQS_MAX / 4) + 1; // 96
pub const BASEPRI_RTQUEUES: i32 = BASEPRI_REALTIME + 1; // 97
pub const MAXPRI_KERNEL: i32 = BASEPRI_REALTIME - 1; // 95
pub const BASEPRI_PREEMPT: i32 = MAXPRI_KERNEL - 3; // 92
pub const BASEPRI_PREEMPT_HIGH: i32 = BASEPRI_PREEMPT + 1; // 93
pub const BASEPRI_VM: i32 = BASEPRI_PREEMPT - 1; // 91
pub const MINPRI_KERNEL: i32 = MAXPRI_KERNEL - (NRQS_MAX / 8) + 1; // 80
pub const BASEPRI_KERNEL: i32 = MINPRI_KERNEL + 1; // 81
pub const MAXPRI_RESERVED: i32 = MINPRI_KERNEL - 1; // 79
pub const BASEPRI_GRAPHICS: i32 = MAXPRI_RESERVED - 3; // 76
pub const MINPRI_RESERVED: i32 = MAXPRI_RESERVED - (NRQS_MAX / 8) + 1; // 64
pub const MAXPRI_USER: i32 = MINPRI_RESERVED - 1; // 63
pub const BASEPRI_DEFAULT: i32 = MAXPRI_USER - (NRQS_MAX / 4); // 31
pub const BASEPRI_CONTROL: i32 = BASEPRI_DEFAULT + 17; // 48
pub const BASEPRI_FOREGROUND: i32 = BASEPRI_DEFAULT + 16; // 47
pub const BASEPRI_BACKGROUND: i32 = BASEPRI_DEFAULT + 15; // 46
pub const BASEPRI_USER_INITIATED: i32 = BASEPRI_DEFAULT + 6; // 37
pub const MAXPRI_SUPPRESSED: i32 = BASEPRI_DEFAULT - 3; // 28
pub const BASEPRI_UTILITY: i32 = BASEPRI_DEFAULT - 11; // 20
pub const MAXPRI_THROTTLE: i32 = MINPRI + 4; // 4
pub const MINPRI_USER: i32 = MINPRI; // 0

pub const MAXPRI_PROMOTE: i32 = MAXPRI_KERNEL;
pub const MINPRI_RWLOCK: i32 = BASEPRI_BACKGROUND;
pub const MINPRI_EXEC: i32 = BASEPRI_DEFAULT;
pub const MINPRI_WAITQ: i32 = BASEPRI_DEFAULT;
pub const MINPRI_FLOOR: i32 = BASEPRI_BACKGROUND;
pub const NRQS: i32 = BASEPRI_REALTIME; // 96

/// Coarse Darwin 25 scheduler priority band classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedPriorityBand {
    Throttle,
    User,
    Reserved,
    Kernel,
    Realtime,
}

/// Classifies a priority in `0..=127` into its Darwin 25 band, or `None` if out of range.
#[inline]
pub const fn classify_sched_priority(pri: i32) -> Option<SchedPriorityBand> {
    if pri < MINPRI || pri > MAXPRI {
        return None;
    }
    if pri >= BASEPRI_REALTIME {
        Some(SchedPriorityBand::Realtime)
    } else if pri >= MINPRI_KERNEL {
        Some(SchedPriorityBand::Kernel)
    } else if pri >= MINPRI_RESERVED {
        Some(SchedPriorityBand::Reserved)
    } else if pri <= MAXPRI_THROTTLE {
        Some(SchedPriorityBand::Throttle)
    } else {
        Some(SchedPriorityBand::User)
    }
}

// ============================================================================
// osfmk/kern/kern_types.h — TIMEOUT_URGENCY_* flags
// ============================================================================

pub const TIMEOUT_URGENCY_SYS_NORMAL: u32 = 0x00;
pub const TIMEOUT_URGENCY_SYS_CRITICAL: u32 = 0x01;
pub const TIMEOUT_URGENCY_SYS_BACKGROUND: u32 = 0x02;
pub const TIMEOUT_URGENCY_USER_MASK: u32 = 0x10;
pub const TIMEOUT_URGENCY_USER_NORMAL: u32 = 0x10;
pub const TIMEOUT_URGENCY_USER_CRITICAL: u32 = 0x11;
pub const TIMEOUT_URGENCY_USER_BACKGROUND: u32 = 0x12;
pub const TIMEOUT_URGENCY_MASK: u32 = 0x13;
pub const TIMEOUT_URGENCY_LEEWAY: u32 = 0x20;
pub const TIMEOUT_URGENCY_FIRST_AVAIL: u32 = 0x40;
pub const TIMEOUT_URGENCY_RATELIMITED: u32 = 0x80;

// ============================================================================
// osfmk/kern/thread_call.h
// ============================================================================

pub const THREAD_CALL_PRIORITY_HIGH: u32 = 0;
pub const THREAD_CALL_PRIORITY_KERNEL: u32 = 1;
pub const THREAD_CALL_PRIORITY_USER: u32 = 2;
pub const THREAD_CALL_PRIORITY_LOW: u32 = 3;
pub const THREAD_CALL_PRIORITY_KERNEL_HIGH: u32 = 4;

pub const THREAD_CALL_OPTIONS_ONCE: u32 = 0x0000_0001;
pub const THREAD_CALL_OPTIONS_SIGNAL: u32 = 0x0000_0002;

pub const THREAD_CALL_DELAY_SYS_NORMAL: u32 = TIMEOUT_URGENCY_SYS_NORMAL;
pub const THREAD_CALL_DELAY_SYS_CRITICAL: u32 = TIMEOUT_URGENCY_SYS_CRITICAL;
pub const THREAD_CALL_DELAY_SYS_BACKGROUND: u32 = TIMEOUT_URGENCY_SYS_BACKGROUND;
pub const THREAD_CALL_DELAY_USER_MASK: u32 = TIMEOUT_URGENCY_USER_MASK;
pub const THREAD_CALL_DELAY_USER_NORMAL: u32 = TIMEOUT_URGENCY_USER_NORMAL;
pub const THREAD_CALL_DELAY_USER_CRITICAL: u32 = TIMEOUT_URGENCY_USER_CRITICAL;
pub const THREAD_CALL_DELAY_USER_BACKGROUND: u32 = TIMEOUT_URGENCY_USER_BACKGROUND;
pub const THREAD_CALL_DELAY_URGENCY_MASK: u32 = TIMEOUT_URGENCY_MASK;
pub const THREAD_CALL_DELAY_LEEWAY: u32 = TIMEOUT_URGENCY_LEEWAY;
pub const THREAD_CALL_CONTINUOUS: u32 = 0x100;

// ============================================================================
// osfmk/kern/timer_call.h
// ============================================================================

pub const END_OF_ALL_TIME: u64 = u64::MAX;
pub const NUM_LATENCY_QOS_TIERS: usize = 6;

pub const TIMER_CALL_SYS_NORMAL: u32 = TIMEOUT_URGENCY_SYS_NORMAL;
pub const TIMER_CALL_SYS_CRITICAL: u32 = TIMEOUT_URGENCY_SYS_CRITICAL;
pub const TIMER_CALL_SYS_BACKGROUND: u32 = TIMEOUT_URGENCY_SYS_BACKGROUND;
pub const TIMER_CALL_USER_MASK: u32 = TIMEOUT_URGENCY_USER_MASK;
pub const TIMER_CALL_USER_NORMAL: u32 = TIMEOUT_URGENCY_USER_NORMAL;
pub const TIMER_CALL_USER_CRITICAL: u32 = TIMEOUT_URGENCY_USER_CRITICAL;
pub const TIMER_CALL_USER_BACKGROUND: u32 = TIMEOUT_URGENCY_USER_BACKGROUND;
pub const TIMER_CALL_URGENCY_MASK: u32 = TIMEOUT_URGENCY_MASK;
pub const TIMER_CALL_LEEWAY: u32 = TIMEOUT_URGENCY_LEEWAY;
pub const TIMER_CALL_LOCAL: u32 = TIMEOUT_URGENCY_FIRST_AVAIL;
pub const TIMER_CALL_RATELIMITED: u32 = TIMEOUT_URGENCY_RATELIMITED;

/// Deterministic coalescing window `(soft_deadline, hard_deadline)` for a timer/thread call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineLeewayWindow {
    pub soft_deadline: u64,
    pub hard_deadline: u64,
    pub effective_leeway: u64,
    pub local_only: bool,
    pub ratelimited: bool,
}

impl DeadlineLeewayWindow {
    /// Computes the coalescing window using Darwin 25 `TIMER_CALL_*` urgency/leeway flags.
    ///
    /// Shift factors mirror the relative aggressiveness of XNU's urgency classes:
    /// - `CRITICAL`: 0% extra slack (0 leeway unless explicitly extended via `TIMER_CALL_LEEWAY`)
    /// - `NORMAL`: `ttd >> 5` (~3.125% of time-to-deadline)
    /// - `BACKGROUND`: `ttd >> 2` (25% of time-to-deadline)
    /// When `TIMER_CALL_LEEWAY` is set, the caller-supplied `explicit_leeway` extends the
    /// computed class leeway (`max`), matching `timer_call.h` comments.
    #[inline]
    pub const fn compute(now: u64, deadline: u64, explicit_leeway: u64, flags: u32) -> Self {
        let ttd = deadline.saturating_sub(now);
        let urgency = flags & TIMER_CALL_URGENCY_MASK;
        let class_leeway = match urgency {
            TIMER_CALL_SYS_CRITICAL | TIMER_CALL_USER_CRITICAL => 0,
            TIMER_CALL_SYS_BACKGROUND | TIMER_CALL_USER_BACKGROUND => ttd >> 2,
            _ => ttd >> 5,
        };
        let effective_leeway = if (flags & TIMER_CALL_LEEWAY) != 0 && explicit_leeway > class_leeway
        {
            explicit_leeway
        } else {
            class_leeway
        };
        Self {
            soft_deadline: deadline,
            hard_deadline: deadline.saturating_add(effective_leeway),
            effective_leeway,
            local_only: (flags & TIMER_CALL_LOCAL) != 0,
            ratelimited: (flags & TIMER_CALL_RATELIMITED) != 0,
        }
    }

    /// Returns `true` if this window overlaps `other` (eligible for coalescing).
    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.soft_deadline <= other.hard_deadline && other.soft_deadline <= self.hard_deadline
    }
}

// ============================================================================
// osfmk/kern/processor.h — processor_state_t
// ============================================================================

pub const PROCESSOR_OFF_LINE: u32 = 0;
// Slot 1 was PROCESSOR_SHUTDOWN (no longer used in xnu-12377.121.6).
pub const PROCESSOR_START: u32 = 2;
pub const PROCESSOR_PENDING_OFFLINE: u32 = 3;
pub const PROCESSOR_IDLE: u32 = 4;
pub const PROCESSOR_DISPATCHING: u32 = 5;
pub const PROCESSOR_RUNNING: u32 = 6;
pub const PROCESSOR_STATE_LEN: u32 = PROCESSOR_RUNNING + 1;

/// Validates `processor_state_t` transitions per the state machine diagram in `osfmk/kern/processor.h`.
#[inline]
pub const fn is_valid_processor_transition(from: u32, to: u32) -> bool {
    matches!(
        (from, to),
        (PROCESSOR_OFF_LINE, PROCESSOR_START)
            | (PROCESSOR_OFF_LINE, PROCESSOR_RUNNING) // boot CPU fast path
            | (PROCESSOR_START, PROCESSOR_RUNNING)
            | (PROCESSOR_RUNNING, PROCESSOR_IDLE)
            | (PROCESSOR_RUNNING, PROCESSOR_PENDING_OFFLINE)
            | (PROCESSOR_IDLE, PROCESSOR_DISPATCHING)
            | (PROCESSOR_IDLE, PROCESSOR_RUNNING)
            | (PROCESSOR_IDLE, PROCESSOR_PENDING_OFFLINE)
            | (PROCESSOR_DISPATCHING, PROCESSOR_RUNNING)
            | (PROCESSOR_DISPATCHING, PROCESSOR_IDLE) // CONFIG_SCHED_DEFERRED_AST cancel
            | (PROCESSOR_PENDING_OFFLINE, PROCESSOR_OFF_LINE)
    )
}
