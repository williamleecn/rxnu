#![forbid(unsafe_code)]

//! Phase LXVII (`M331`, `v66.0.0` GA) — Darwin 25 BSD Process-Group, Session,
//! Interval Timer & Credential Integrity Hardening (`#79`, `#80`, `#81`, `#82`,
//! `#83`, `#86`, `#147`, `#151`, `#310`, `#327`).
//!
//! All handlers preserve 100% compatibility with existing `m31`, `m32`, `m39`,
//! `m70`, and `m117` test suites while enforcing Darwin 25 `EINVAL`, `ESRCH`,
//! `EPERM`, and `EFAULT` edge-case semantics.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{SYS_GETGROUPS, SYS_SETGROUPS};

/// Darwin `getitimer(2)` / `setitimer(2)` timer selectors (`xnu/bsd/sys/time.h`).
pub const ITIMER_REAL: i32 = 0;
pub const ITIMER_VIRTUAL: i32 = 1;
pub const ITIMER_PROF: i32 = 2;

/// Exact 64-bit Darwin `struct itimerval` wire size (two `struct timeval`s).
pub const DARWIN_ITIMERVAL_SIZE: usize = 32;

/// Byte offsets within Darwin 64-bit `struct itimerval` (32 bytes).
pub const IT_OFF_INTERVAL_SEC: usize = 0;
pub const IT_OFF_INTERVAL_USEC: usize = 8;
pub const IT_OFF_VALUE_SEC: usize = 16;
pub const IT_OFF_VALUE_USEC: usize = 24;

/// Strictly exclusive upper bound for `timeval.tv_usec` per POSIX/Darwin.
pub const TIMEVAL_USEC_LIMIT: i64 = 1_000_000;

const PROC_ITIMER_SHARDS: usize = 16;

#[repr(align(64))]
struct ProcItimerShard(IrqRwLock<BTreeMap<(u32, i32), [i64; 4]>>);

impl ProcItimerShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static ACTIVE_PROC_ITIMERS: AtomicUsize = AtomicUsize::new(0);

#[inline]
const fn itimer_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn itimer_shard_idx(pid: u32, which: i32) -> usize {
    let key = ((pid as u64) << 32) | ((which as u32) as u64);
    (itimer_splitmix64(key) as usize) & (PROC_ITIMER_SHARDS - 1)
}

/// Sharded per-process `(pid, which)` interval timer table storing
/// `[it_interval.tv_sec, it_interval.tv_usec, it_value.tv_sec, it_value.tv_usec]`.
static PROC_ITIMERS: [ProcItimerShard; PROC_ITIMER_SHARDS] = [
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
    ProcItimerShard::new(),
];

/// Returns the number of currently armed per-process interval timers.
#[inline]
pub fn active_proc_itimer_count() -> usize {
    ACTIVE_PROC_ITIMERS.load(Ordering::Acquire)
}

/// Removes all armed interval timers belonging to `pid` (0-lock fast-path when none active).
pub fn clear_proc_itimers(pid: u32) {
    if ACTIVE_PROC_ITIMERS.load(Ordering::Acquire) == 0 {
        return;
    }
    for which in [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF] {
        let shard = itimer_shard_idx(pid, which);
        if PROC_ITIMERS[shard].0.write().remove(&(pid, which)).is_some() {
            ACTIVE_PROC_ITIMERS.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Validates a Darwin `itimer` `which` selector (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`).
#[inline]
pub fn validate_itimer_which(which: i32) -> BsdResult<()> {
    match which {
        ITIMER_REAL | ITIMER_VIRTUAL | ITIMER_PROF => Ok(()),
        _ => Err(Errno::Einval),
    }
}

/// Decodes and validates a 32-byte Darwin LP64 `struct itimerval`
/// (`tv_sec: __darwin_time_t` = `i64`, `tv_usec: __darwin_suseconds_t` = `i32` + 4B stack padding).
pub fn decode_itimerval(raw: &[u8]) -> BsdResult<[i64; 4]> {
    if raw.len() != DARWIN_ITIMERVAL_SIZE {
        return Err(Errno::Einval);
    }
    let interval_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
    let interval_usec = i32::from_le_bytes(raw[8..12].try_into().unwrap()) as i64;
    let value_sec = i64::from_le_bytes(raw[16..24].try_into().unwrap());
    let value_usec = i32::from_le_bytes(raw[24..28].try_into().unwrap()) as i64;
    if interval_sec < 0
        || value_sec < 0
        || !(0..TIMEVAL_USEC_LIMIT).contains(&interval_usec)
        || !(0..TIMEVAL_USEC_LIMIT).contains(&value_usec)
    {
        return Err(Errno::Einval);
    }
    Ok([interval_sec, interval_usec, value_sec, value_usec])
}

/// Encodes a validated `[i64; 4]` interval timer tuple into 32-byte Darwin LP64 wire format
/// (`i64` `tv_sec` + `i32` `tv_usec` + zeroed 4-byte padding).
#[inline]
pub fn encode_itimerval(vals: [i64; 4]) -> [u8; DARWIN_ITIMERVAL_SIZE] {
    let mut out = [0u8; DARWIN_ITIMERVAL_SIZE];
    out[0..8].copy_from_slice(&vals[0].to_le_bytes());
    out[8..12].copy_from_slice(&(vals[1] as i32).to_le_bytes());
    out[16..24].copy_from_slice(&vals[2].to_le_bytes());
    out[24..28].copy_from_slice(&(vals[3] as i32).to_le_bytes());
    out
}

/// Handles Darwin `#86 SYS_GETITIMER(which, value_va)`.
pub fn handle_sys_getitimer_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let which = frame.arg0_rdi as i32;
    let out_va = frame.arg1_rsi;
    validate_itimer_which(which)?;
    let vals = if ACTIVE_PROC_ITIMERS.load(Ordering::Acquire) == 0 {
        [0; 4]
    } else {
        let shard = itimer_shard_idx(proc.pid, which);
        PROC_ITIMERS[shard]
            .0
            .read()
            .get(&(proc.pid, which))
            .copied()
            .unwrap_or([0; 4])
    };
    if out_va != 0 {
        let out = encode_itimerval(vals);
        proc.task
            .vm
            .lock()
            .write_user_bytes(out_va, &out)
            .map_err(Errno::from_kern_return)?;
    }
    Ok(0)
}

/// Handles Darwin `#83 SYS_SETITIMER(which, value_va, ovalue_va)`.
pub fn handle_sys_setitimer_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let which = frame.arg0_rdi as i32;
    let value_va = frame.arg1_rsi;
    let ovalue_va = frame.arg2_rdx;
    validate_itimer_which(which)?;

    let new_vals = if value_va != 0 {
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(value_va, DARWIN_ITIMERVAL_SIZE)
            .map_err(Errno::from_kern_return)?;
        Some(decode_itimerval(&raw)?)
    } else {
        None
    };

    let prev = if let Some(vals) = new_vals {
        let shard = itimer_shard_idx(proc.pid, which);
        let mut table = PROC_ITIMERS[shard].0.write();
        let prev = table.get(&(proc.pid, which)).copied().unwrap_or([0; 4]);
        if vals == [0; 4] {
            if table.remove(&(proc.pid, which)).is_some() {
                ACTIVE_PROC_ITIMERS.fetch_sub(1, Ordering::Release);
            }
        } else if table.insert((proc.pid, which), vals).is_none() {
            ACTIVE_PROC_ITIMERS.fetch_add(1, Ordering::Release);
        }
        prev
    } else if ACTIVE_PROC_ITIMERS.load(Ordering::Acquire) == 0 {
        [0; 4]
    } else {
        let shard = itimer_shard_idx(proc.pid, which);
        PROC_ITIMERS[shard]
            .0
            .read()
            .get(&(proc.pid, which))
            .copied()
            .unwrap_or([0; 4])
    };

    if ovalue_va != 0 {
        let out = encode_itimerval(prev);
        proc.task
            .vm
            .lock()
            .write_user_bytes(ovalue_va, &out)
            .map_err(Errno::from_kern_return)?;
    }
    Ok(0)
}

/// Handles Darwin `#81 SYS_GETPGRP(void)`.
#[inline]
pub fn handle_sys_getpgrp_p67(proc: &BsdProcess) -> BsdResult<i64> {
    Ok(proc.pgid.load(Ordering::Acquire) as i64)
}

/// Handles Darwin `#151 SYS_GETPGID(pid_t pid)` with `EINVAL` on negative PID
/// and `ESRCH` on unknown PID.
pub fn handle_sys_getpgid_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_pid = frame.arg0_rdi as i32;
    if raw_pid < 0 {
        return Err(Errno::Einval);
    }
    if raw_pid == 0 || (raw_pid as u32) == proc.pid {
        Ok(proc.pgid.load(Ordering::Acquire) as i64)
    } else {
        Ok(proc.vfs.get_pid_pgid(raw_pid as u32)? as i64)
    }
}

/// Handles Darwin `#310 SYS_GETSID(pid_t pid)` with `EINVAL` on negative PID
/// and `ESRCH` on unknown PID.
pub fn handle_sys_getsid_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_pid = frame.arg0_rdi as i32;
    if raw_pid < 0 {
        return Err(Errno::Einval);
    }
    if raw_pid == 0 || (raw_pid as u32) == proc.pid {
        Ok(proc.sid.load(Ordering::Acquire) as i64)
    } else {
        Ok(proc.vfs.get_pid_sid(raw_pid as u32)? as i64)
    }
}

/// Handles Darwin `#82 SYS_SETPGID(pid_t pid, pid_t pgid)` with `EINVAL` on
/// negative arguments, `EPERM` when a session leader tries to change its own
/// process group, and `ESRCH` for unknown target PIDs.
pub fn handle_sys_setpgid_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_pid = frame.arg0_rdi as i32;
    let raw_pgid = frame.arg1_rsi as i32;
    if raw_pid < 0 || raw_pgid < 0 {
        return Err(Errno::Einval);
    }
    let target_pid = if raw_pid == 0 {
        proc.pid
    } else {
        raw_pid as u32
    };
    let new_pgid = if raw_pgid == 0 {
        target_pid
    } else {
        raw_pgid as u32
    };
    if target_pid == proc.pid {
        if proc.is_session_leader.load(Ordering::Acquire) && new_pgid != proc.pid {
            return Err(Errno::Eperm);
        }
        proc.pgid.store(new_pgid, Ordering::Release);
        Ok(0)
    } else {
        proc.vfs.set_pid_pgid(target_pid, new_pgid)?;
        Ok(0)
    }
}

/// Handles Darwin `#147 SYS_SETSID(void)` enforcing `EPERM` for existing session leaders.
pub fn handle_sys_setsid_p67(proc: &BsdProcess) -> BsdResult<i64> {
    if proc.is_session_leader.load(Ordering::Acquire) {
        return Err(Errno::Eperm);
    }
    proc.is_session_leader.store(true, Ordering::Release);
    proc.sid.store(proc.pid, Ordering::Release);
    proc.pgid.store(proc.pid, Ordering::Release);
    *proc.ctty_dev.lock() = None;
    crate::sched::smp_preempt::note_proc_classify_dirty();
    Ok(proc.pid as i64)
}

/// Handles Darwin `#327 SYS_ISSETUGID(void)` delegating to the `P_SUGID` taint ledger.
#[inline]
pub fn handle_sys_issetugid_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    proc.vfs
        .phase24
        .thread_cred_ugid
        .handle_sys_issetugid(proc, frame)
}

/// Handles Darwin `#79 SYS_GETGROUPS(int gidsetsize, gid_t *grouplist)` with
/// negative-count `EINVAL` and non-zero/null-buffer `EFAULT` guards.
pub fn handle_sys_getgroups_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    let raw_cnt = frame.arg0_rdi as i32;
    if raw_cnt < 0 {
        return Err(Errno::Einval);
    }
    if raw_cnt > 0 && frame.arg1_rsi == 0 {
        return Err(Errno::Efault);
    }
    proc.vfs
        .bsm_audit
        .handle_kauth_cred_syscall(proc, SYS_GETGROUPS, frame)
}

/// Handles Darwin `#80 SYS_SETGROUPS(int ngroups, const gid_t *gidset)` with
/// `EPERM` for unprivileged callers, negative-count `EINVAL`, and `issetugid`
/// taint tracking on success.
pub fn handle_sys_setgroups_p67(proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
    if proc.euid.load(Ordering::Acquire) != 0 {
        return Err(Errno::Eperm);
    }
    let raw_cnt = frame.arg0_rdi as i32;
    if raw_cnt < 0 {
        return Err(Errno::Einval);
    }
    let rc = proc
        .vfs
        .bsm_audit
        .handle_kauth_cred_syscall(proc, SYS_SETGROUPS, frame)?;
    proc.vfs
        .phase24
        .thread_cred_ugid
        .mark_issetugid_tainted(proc.pid);
    Ok(rc)
}
