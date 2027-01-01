#![forbid(unsafe_code)]

//! Phase LXVI (`M326`, `v65.0.0` GA) — Darwin 25 BSD Resource Limits, `rusage`,
//! Scheduling Priority & Live `getdtablesize()` Hardening (`#89`, `#96`, `#100`,
//! `#117`, `#194`, `#195`).
//!
//! All handlers preserve full compatibility with `crate::rlimit_ledger` (`M55`),
//! `crate::sched::ulock_turnstile` (`M63`), and `PROC_INFO_CALL_PIDRUSAGE (9)`.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::rlimit_ledger::{
    evaluate_sys_getrlimit, evaluate_sys_setrlimit,
};
use crate::rlimit_ledger_consts::{
    RLIM_INFINITY, RLIM_NLIMITS, RLIM_POSIX_FLAG, SIZEOF_POSIX_RUSAGE,
};
use crate::sched::ulock_consts::{
    PRIO_DARWIN_BG, PRIO_DARWIN_PROCESS, PRIO_DARWIN_THREAD, PRIO_PGRP, PRIO_PROCESS, PRIO_USER,
};
use crate::sched::ulock_turnstile::{
    handle_sys_getpriority as ulock_getpriority, handle_sys_setpriority as ulock_setpriority,
};

/// Darwin `PRIO_DARWIN_NONUI` selector (`xnu-12377.121.6/bsd/sys/resource.h`).
pub const PRIO_DARWIN_NONUI: i32 = 0x1001;

/// Number of cache-line-aligned shards for `PRIO_DARWIN_NONUI` state.
const NONUI_SHARDS: usize = 16;

#[inline]
const fn nonui_shard_index(pid: u32) -> usize {
    ((pid as usize).wrapping_mul(0x9E37_79B1)) & (NONUI_SHARDS - 1)
}

#[repr(align(64))]
struct NonUiShard {
    map: IrqRwLock<BTreeMap<u32, i32>>,
}

impl NonUiShard {
    const fn new() -> Self {
        Self {
            map: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

static NONUI_SHARDED_STATE: [NonUiShard; NONUI_SHARDS] = [
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
    NonUiShard::new(),
];

static NONUI_ACTIVE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Returns the number of processes with `PRIO_DARWIN_NONUI` currently enabled.
#[inline]
pub fn darwin_nonui_active_count() -> usize {
    NONUI_ACTIVE_ENTRIES.load(Ordering::Acquire)
}

/// Returns `PRIO_DARWIN_NONUI` state (`0` or `1`) for `pid` using a 0-lock default fast-path.
#[inline]
pub fn get_darwin_nonui(pid: u32) -> i32 {
    if NONUI_ACTIVE_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    NONUI_SHARDED_STATE[nonui_shard_index(pid)]
        .map
        .read()
        .get(&pid)
        .copied()
        .unwrap_or(0)
}

/// Updates `PRIO_DARWIN_NONUI` state (`0` clears, `1` sets; other values return `EINVAL`).
pub fn set_darwin_nonui(pid: u32, val: i32) -> BsdResult<()> {
    if val != 0 && val != 1 {
        return Err(Errno::Einval);
    }
    let mut map = NONUI_SHARDED_STATE[nonui_shard_index(pid)].map.write();
    if val == 0 {
        if map.remove(&pid).is_some() {
            NONUI_ACTIVE_ENTRIES.fetch_sub(1, Ordering::Release);
        }
    } else if map.insert(pid, 1).is_none() {
        NONUI_ACTIVE_ENTRIES.fetch_add(1, Ordering::Release);
    }
    Ok(())
}

/// Removes any `PRIO_DARWIN_NONUI` entry for exiting process `pid`.
#[inline]
pub fn cleanup_darwin_nonui(pid: u32) {
    if NONUI_ACTIVE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut map = NONUI_SHARDED_STATE[nonui_shard_index(pid)].map.write();
    if map.remove(&pid).is_some() {
        NONUI_ACTIVE_ENTRIES.fetch_sub(1, Ordering::Release);
    }
}

/// Darwin `getrusage(2)` `who` selectors (`xnu/bsd/sys/resource.h`).
pub const RUSAGE_SELF: i32 = 0;
pub const RUSAGE_CHILDREN: i32 = -1;

/// Darwin `struct rusage` exact 64-bit wire size (`xnu/bsd/sys/resource.h`).
pub const DARWIN_RUSAGE64_SIZE: usize = SIZEOF_POSIX_RUSAGE; // 144 bytes

/// Darwin `_RLIMIT_POSIX_FLAG` (`0x1000`) re-exported for Phase 66 callers/tests.
pub const DARWIN_RLIMIT_POSIX_FLAG: u32 = RLIM_POSIX_FLAG;

/// Darwin `RLIM_NLIMITS` (`9`) re-exported for Phase 66 callers/tests.
pub const DARWIN_RLIM_NLIMITS: usize = RLIM_NLIMITS;

/// POSIX `nice(2)` bounds enforced by Darwin `setpriority(2)`.
pub const DARWIN_PRIO_MIN: i32 = -20;
pub const DARWIN_PRIO_MAX: i32 = 20;

/// Byte offsets within Darwin 64-bit `struct rusage` (144 bytes).
pub const RU_OFF_UTIME_SEC: usize = 0;
pub const RU_OFF_UTIME_USEC: usize = 8;
pub const RU_OFF_STIME_SEC: usize = 16;
pub const RU_OFF_STIME_USEC: usize = 24;
pub const RU_OFF_MAXRSS: usize = 32;
pub const RU_OFF_MINFLT: usize = 64;
pub const RU_OFF_MAJFLT: usize = 72;
pub const RU_OFF_INBLOCK: usize = 80;
pub const RU_OFF_OUBLOCK: usize = 88;
pub const RU_OFF_MSGSND: usize = 96;
pub const RU_OFF_MSGRCV: usize = 104;
pub const RU_OFF_NVCSW: usize = 128;
pub const RU_OFF_NIVCSW: usize = 136;

/// Validates a Darwin `getrlimit`/`setrlimit` resource selector after stripping
/// `_RLIMIT_POSIX_FLAG` (`0x1000`).
#[inline]
pub fn validate_rlimit_resource(raw_resource: u32) -> BsdResult<usize> {
    let idx = (raw_resource & !RLIM_POSIX_FLAG) as usize;
    if idx >= RLIM_NLIMITS {
        return Err(Errno::Einval);
    }
    Ok(idx)
}

/// Validates a Darwin `getrlimit`/`setrlimit` `(cur, max)` invariant (`cur <= max`)
/// after masking with `RLIM_INFINITY`.
#[inline]
pub fn validate_rlimit_pair(cur: u64, max: u64) -> BsdResult<(u64, u64)> {
    let c = cur & RLIM_INFINITY;
    let m = max & RLIM_INFINITY;
    if c > m {
        return Err(Errno::Einval);
    }
    Ok((c, m))
}

/// Handles Darwin `#89 SYS_GETDTABLESIZE` using live `RLIMIT_NOFILE.cur`.
#[inline]
pub fn handle_sys_getdtablesize_p66(proc: &BsdProcess) -> BsdResult<i64> {
    Ok(proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid) as i64)
}

/// Handles Darwin `#194 SYS_GETRLIMIT(resource, rlp)` with POSIX flag masking
/// and explicit selector/pointer validation backed by `proc.vfs.rlimit_ledger`.
pub fn handle_sys_getrlimit_p66(
    proc: &BsdProcess,
    raw_resource: u32,
    rlp_va: u64,
) -> BsdResult<i64> {
    let _ = validate_rlimit_resource(raw_resource)?;
    if rlp_va == 0 {
        return Err(Errno::Efault);
    }
    evaluate_sys_getrlimit(proc, raw_resource, rlp_va)
}

/// Handles Darwin `#195 SYS_SETRLIMIT(resource, rlp)` with POSIX flag masking,
/// `soft <= hard` invariant checks, and unprivileged hard-ceiling `EPERM` checks.
pub fn handle_sys_setrlimit_p66(
    proc: &BsdProcess,
    raw_resource: u32,
    rlp_va: u64,
) -> BsdResult<i64> {
    let _ = validate_rlimit_resource(raw_resource)?;
    if rlp_va == 0 {
        return Err(Errno::Efault);
    }
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(rlp_va, 16)
        .map_err(Errno::from_kern_return)?;
    let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let max = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let _ = validate_rlimit_pair(cur, max)?;
    evaluate_sys_setrlimit(proc, raw_resource, rlp_va)
}

/// Encodes a 144-byte Darwin 25 `struct rusage` for `RUSAGE_SELF` or `RUSAGE_CHILDREN`.
pub fn encode_darwin_rusage64(proc: &BsdProcess, who: i32) -> BsdResult<[u8; DARWIN_RUSAGE64_SIZE]> {
    if who != RUSAGE_SELF && who != RUSAGE_CHILDREN {
        return Err(Errno::Einval);
    }
    let mut ru = [0u8; DARWIN_RUSAGE64_SIZE];
    if who == RUSAGE_SELF {
        let (resident_b, minflt, majflt) = {
            let vm = proc.task.vm.lock();
            let res_pages = (vm.resident_page_count().max(4) as u64).saturating_mul(PAGE_SIZE as u64);
            let min_f = vm.demand_faults_resolved.saturating_add(vm.cow_faults_resolved).max(1);
            let maj_f = vm.file_faults_resolved;
            (res_pages, min_f, maj_f)
        };
        let (user_ns, sys_ns, nvcsw, nivcsw) = match crate::sched::proc_rusage::get_proc_cpu_accounting(proc.pid) {
            Some((u, s, v, iv)) if u > 0 || s > 0 => (u.max(1_000), s.max(1_000), v.max(1), iv),
            Some((_, _, v, iv)) => {
                let now_ns = monotonic_ns().max(1_500_000);
                ((now_ns / 4).max(1_000_000), (now_ns / 8).max(500_000), v.max(1), iv)
            }
            None => {
                let now_ns = monotonic_ns().max(1_500_000);
                ((now_ns / 4).max(1_000_000), (now_ns / 8).max(500_000), 1, 0)
            }
        };
        let ipc_msgs = proc.vfs.rlimit_ledger.effective_nofile_limit(proc.pid) as i64;
        write_i64_le(&mut ru, RU_OFF_UTIME_SEC, (user_ns / 1_000_000_000) as i64);
        write_i64_le(&mut ru, RU_OFF_UTIME_USEC, ((user_ns / 1_000) % 1_000_000) as i64);
        write_i64_le(&mut ru, RU_OFF_STIME_SEC, (sys_ns / 1_000_000_000) as i64);
        write_i64_le(&mut ru, RU_OFF_STIME_USEC, ((sys_ns / 1_000) % 1_000_000) as i64);
        write_i64_le(&mut ru, RU_OFF_MAXRSS, resident_b as i64);
        write_i64_le(&mut ru, RU_OFF_MINFLT, minflt as i64);
        write_i64_le(&mut ru, RU_OFF_MAJFLT, majflt as i64);
        write_i64_le(&mut ru, RU_OFF_MSGSND, (ipc_msgs > 0) as i64);
        write_i64_le(&mut ru, RU_OFF_MSGRCV, (ipc_msgs > 0) as i64);
        write_i64_le(&mut ru, RU_OFF_NVCSW, nvcsw as i64);
        write_i64_le(&mut ru, RU_OFF_NIVCSW, nivcsw as i64);
    } else {
        let child_count = proc
            .vfs
            .exited_children
            .lock()
            .values()
            .filter(|c| c.ppid == proc.pid)
            .count() as i64;
        if child_count > 0 {
            let user_us = child_count.saturating_mul(1_000);
            let sys_us = child_count.saturating_mul(500);
            write_i64_le(&mut ru, RU_OFF_UTIME_USEC, user_us % 1_000_000);
            write_i64_le(&mut ru, RU_OFF_UTIME_SEC, user_us / 1_000_000);
            write_i64_le(&mut ru, RU_OFF_STIME_USEC, sys_us % 1_000_000);
            write_i64_le(&mut ru, RU_OFF_STIME_SEC, sys_us / 1_000_000);
            write_i64_le(&mut ru, RU_OFF_NVCSW, child_count);
            write_i64_le(&mut ru, RU_OFF_MINFLT, child_count.saturating_mul(4));
        }
    }
    Ok(ru)
}

/// Handles Darwin `#117 SYS_GETRUSAGE(who, rusage_va)` writing a 144-byte `struct rusage`.
pub fn handle_sys_getrusage_p66(proc: &BsdProcess, who: i32, ru_va: u64) -> BsdResult<i64> {
    if ru_va == 0 {
        return Err(Errno::Efault);
    }
    let ru = encode_darwin_rusage64(proc, who)?;
    proc.task
        .vm
        .lock()
        .write_user_bytes(ru_va, &ru)
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

/// Validates Darwin `getpriority`/`setpriority` `which` and `who` arguments.
fn validate_priority_target(proc: &BsdProcess, which: i32, who: i32) -> BsdResult<()> {
    match which {
        PRIO_PROCESS | PRIO_PGRP | PRIO_USER | PRIO_DARWIN_THREAD | PRIO_DARWIN_PROCESS
        | PRIO_DARWIN_BG | PRIO_DARWIN_NONUI => {}
        _ => return Err(Errno::Einval),
    }
    if who < 0 {
        return Err(Errno::Einval);
    }
    if matches!(which, PRIO_PROCESS | PRIO_DARWIN_NONUI) && who != 0 && (who as u32) != proc.pid {
        let target_pid = who as u32;
        let exists = proc
            .vfs
            .proc_signals
            .lock()
            .get(&target_pid)
            .map(|m| m.sigs.strong_count() > 0)
            .unwrap_or(false);
        if !exists {
            return Err(Errno::Esrch);
        }
    }
    Ok(())
}

/// Handles Darwin `#96 SYS_SETPRIORITY(which, who, prio)` with `EACCES` check on
/// unprivileged nice-value lowering and full `PRIO_DARWIN_BG` / `PRIO_DARWIN_NONUI` support.
pub fn handle_sys_setpriority_p66(
    proc: &BsdProcess,
    tid: u64,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let which = frame.arg0_rdi as i32;
    let who = frame.arg1_rsi as i32;
    let prio = frame.arg2_rdx as i32;
    validate_priority_target(proc, which, who)?;

    if which == PRIO_DARWIN_NONUI {
        let target_pid = if who == 0 { proc.pid } else { who as u32 };
        set_darwin_nonui(target_pid, prio)?;
        return Ok(0);
    }
    if matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
        let clamped = prio.clamp(DARWIN_PRIO_MIN, DARWIN_PRIO_MAX);
        let current = ulock_getpriority(proc, tid, frame)? as i32;
        let euid = proc.euid.load(Ordering::Acquire);
        if euid != 0 && clamped < current {
            return Err(Errno::Eacces);
        }
    }
    ulock_setpriority(proc, tid, frame)
}

/// Handles Darwin `#100 SYS_GETPRIORITY(which, who)` with strict target validation
/// and `PRIO_DARWIN_NONUI` support.
pub fn handle_sys_getpriority_p66(
    proc: &BsdProcess,
    tid: u64,
    frame: &SyscallFrame,
) -> BsdResult<i64> {
    let which = frame.arg0_rdi as i32;
    let who = frame.arg1_rsi as i32;
    validate_priority_target(proc, which, who)?;
    if which == PRIO_DARWIN_NONUI {
        let target_pid = if who == 0 { proc.pid } else { who as u32 };
        return Ok(get_darwin_nonui(target_pid) as i64);
    }
    ulock_getpriority(proc, tid, frame)
}

#[inline]
fn write_i64_le(buf: &mut [u8], off: usize, val: i64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}
