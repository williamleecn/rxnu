#![forbid(unsafe_code)]

//! Zero-Overhead-When-Off Per-PID Kernel Syscall Ring Tracer (`kern.rxnu_trace_pid` / `kern.rxnu_trace_dump`).
//!
//! - `kern.rxnu_trace_pid` (`[1, 290]`, RW int): `0` = disabled (single `Relaxed` load), `> 0` = trace PID,
//!   `-1` = trace all PIDs, `-2` = trace every process whose `comm` contains `kern.rxnu_trace_comm`
//!   (armed before the process exists, so early startup is captured). Writing resets the ring.
//! - `kern.rxnu_trace_dump` (`[1, 291]`, RD string): returns chronological trace lines with microsecond timestamps.
//! - `kern.rxnu_trace_flags` (`[1, 292]`, RW int): bit0 = record only syscalls that returned an error.
//! - `kern.rxnu_trace_comm` (`[1, 293]`, RW string): substring matched against the process `comm`;
//!   writing a non-empty value switches the tracer to comm mode (`trace_pid = -2`).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use rxnu_hal::arch::{SyscallAction, SyscallFrame, XnuSyscall};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

const TRACE_RING_CAP: usize = 4096;
/// `kern.rxnu_trace_pid` value meaning "match processes by `kern.rxnu_trace_comm`".
pub const TRACE_PID_BY_COMM: i32 = -2;
/// `kern.rxnu_trace_flags` bit: keep only failing syscalls.
pub const TRACE_FLAG_ERRORS_ONLY: u32 = 1;

#[derive(Debug, Clone, Copy)]
struct TraceEntry {
    ts_us: u64,
    pid: u32,
    tid: u64,
    class: u8,
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    ret: i64,
    is_err: bool,
}

struct TraceRing {
    entries: VecDeque<TraceEntry>,
    dropped: u64,
}

impl TraceRing {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            dropped: 0,
        }
    }
}

static TRACE_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRACE_TARGET_COUNT: AtomicUsize = AtomicUsize::new(0);
static TRACE_TARGET_PID: AtomicI32 = AtomicI32::new(0);
static TRACE_FLAGS: AtomicU32 = AtomicU32::new(0);
static TRACE_COMM: IrqRwLock<String> = IrqRwLock::new(String::new());
static TRACE_RING: IrqRwLock<TraceRing> = IrqRwLock::new(TraceRing::new());

/// Fast path guard checked at syscall entry/exit: single relaxed atomic load when disabled.
#[inline]
pub fn is_tracing_any() -> bool {
    TRACE_ACTIVE.load(Ordering::Relaxed)
}

/// Returns the number of active trace filter targets (`0` when idle).
#[inline]
pub fn trace_target_count() -> usize {
    TRACE_TARGET_COUNT.load(Ordering::Acquire)
}

/// Returns `true` when the tracer selects processes by `comm` instead of PID.
#[inline]
pub fn is_comm_mode() -> bool {
    TRACE_ACTIVE.load(Ordering::Relaxed) && TRACE_TARGET_PID.load(Ordering::Relaxed) == TRACE_PID_BY_COMM
}

/// Returns `true` iff `comm` contains the armed `kern.rxnu_trace_comm` pattern.
pub fn comm_matches(comm: &str) -> bool {
    if !TRACE_ACTIVE.load(Ordering::Acquire) || TRACE_TARGET_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    let pat = TRACE_COMM.read();
    !pat.is_empty() && comm.contains(pat.as_str())
}

/// Returns `true` iff `pid` matches the active `kern.rxnu_trace_pid` filter.
#[inline]
pub fn is_tracing_pid(pid: u32) -> bool {
    if !TRACE_ACTIVE.load(Ordering::Relaxed) {
        return false;
    }
    let target = TRACE_TARGET_PID.load(Ordering::Relaxed);
    target != 0 && target != TRACE_PID_BY_COMM && (target < 0 || target as u32 == pid)
}

/// Updates `kern.rxnu_trace_pid` and clears previously captured entries.
pub fn set_trace_pid(pid: i32) {
    TRACE_TARGET_PID.store(pid, Ordering::Release);
    let active = pid != 0;
    let count = if pid == TRACE_PID_BY_COMM {
        usize::from(!TRACE_COMM.read().is_empty())
    } else {
        usize::from(active)
    };
    TRACE_TARGET_COUNT.store(count, Ordering::Release);
    TRACE_ACTIVE.store(active, Ordering::Release);
    let mut ring = TRACE_RING.write();
    ring.entries.clear();
    ring.dropped = 0;
}

/// Updates `kern.rxnu_trace_flags`.
pub fn set_trace_flags(flags: u32) {
    TRACE_FLAGS.store(flags, Ordering::Release);
}

/// Reads `kern.rxnu_trace_flags`.
pub fn get_trace_flags() -> u32 {
    TRACE_FLAGS.load(Ordering::Acquire)
}

/// Arms comm-mode tracing (`trace_pid = -2`) for `pattern`; an empty pattern disables tracing.
pub fn set_trace_comm(pattern: &str) {
    *TRACE_COMM.write() = String::from(pattern);
    set_trace_pid(if pattern.is_empty() { 0 } else { TRACE_PID_BY_COMM });
}

/// Reads `kern.rxnu_trace_comm`.
pub fn get_trace_comm() -> String {
    TRACE_COMM.read().clone()
}

/// Reads the current `kern.rxnu_trace_pid` filter.
#[inline]
pub fn get_trace_pid() -> i32 {
    TRACE_TARGET_PID.load(Ordering::Acquire)
}

/// Appends one decoded syscall event to the bounded ring buffer.
#[allow(clippy::too_many_arguments)]
pub fn record_syscall_event(
    pid: u32,
    tid: u64,
    class: u8,
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    ret: i64,
    is_err: bool,
) {
    if !is_err && (TRACE_FLAGS.load(Ordering::Relaxed) & TRACE_FLAG_ERRORS_ONLY) != 0 {
        return;
    }
    let mut ring = TRACE_RING.write();
    if ring.entries.len() >= TRACE_RING_CAP {
        ring.entries.pop_front();
        ring.dropped = ring.dropped.saturating_add(1);
    }
    ring.entries.push_back(TraceEntry {
        ts_us: monotonic_ns() / 1_000,
        pid,
        tid,
        class,
        num,
        a0,
        a1,
        a2,
        ret,
        is_err,
    });
}

/// Records a completed syscall from the preemptive bridge (`SyscallFrame` + `SyscallAction`).
/// Callers must have already applied the PID / comm filter.
pub fn record_bridge_action(
    pid: u32,
    tid: u64,
    decoded: XnuSyscall,
    frame: &SyscallFrame,
    act: &SyscallAction,
) {
    let (class, num) = match decoded {
        XnuSyscall::UnixBsd(n) => (0u8, n),
        XnuSyscall::MachTrap(n) => (1u8, n),
        XnuSyscall::MachineDep(n) => (2u8, n),
        XnuSyscall::IokitUserClientTrap => (3u8, 100),
        XnuSyscall::Diagnostics(n) => (4u8, n),
        XnuSyscall::MachIpc(n) => (5u8, n),
        XnuSyscall::Invalid { raw_rax } => (6u8, (raw_rax & 0xFFFF_FFFF) as u32),
    };
    let (ret, is_err) = match *act {
        SyscallAction::ReturnToUser(v) => (v, false),
        SyscallAction::ReturnDualToUser(v, _) => (v, false),
        SyscallAction::ReturnBsdError(e) => (e as i64, true),
        SyscallAction::ExitRing3Session(c) => (c, false),
        SyscallAction::SwitchToRing3Context(_) => (0, false),
    };
    record_syscall_event(
        pid,
        tid,
        class,
        num,
        frame.arg0_rdi,
        frame.arg1_rsi,
        frame.arg2_rdx,
        ret,
        is_err,
    );
}

/// Formats the captured trace ring for `sysctl kern.rxnu_trace_dump`.
pub fn format_trace_dump() -> String {
    let target = get_trace_pid();
    let ring = TRACE_RING.read();
    let mut out = format!(
        "trace_pid={} comm={} flags={} count={} dropped={}\n",
        target,
        get_trace_comm(),
        get_trace_flags(),
        ring.entries.len(),
        ring.dropped
    );
    for e in &ring.entries {
        let cls = match e.class {
            0 => "bsd",
            1 => "mach",
            2 => "mdep",
            3 => "iokit",
            4 => "diag",
            5 => "ipc",
            _ => "raw",
        };
        if e.is_err {
            out.push_str(&format!(
                "{} pid={} tid=0x{:x} {}#{}(0x{:x},0x{:x},0x{:x}) -> ERR={}\n",
                e.ts_us, e.pid, e.tid, cls, e.num, e.a0, e.a1, e.a2, e.ret
            ));
        } else {
            out.push_str(&format!(
                "{} pid={} tid=0x{:x} {}#{}(0x{:x},0x{:x},0x{:x}) -> 0x{:x}\n",
                e.ts_us, e.pid, e.tid, cls, e.num, e.a0, e.a1, e.a2, e.ret as u64
            ));
        }
    }
    out
}
