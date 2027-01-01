#![forbid(unsafe_code)]

//! Per-PID accumulated CPU time (`user_ns`, `sys_ns`) and context switch (`nvcsw`, `nivcsw`)
//! accounting table shared between `sched/` and `syscall/rlimit_rusage_p66.rs` without touching
//! `proc/mod.rs`.

use alloc::collections::BTreeMap;
use rxnu_hal::sync::IrqSpinLock;

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcCpuAccounting {
    pub user_ns: u64,
    pub sys_ns: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
}

static PROC_CPU_ACCOUNTING: IrqSpinLock<BTreeMap<u32, ProcCpuAccounting>> =
    IrqSpinLock::new(BTreeMap::new());

/// Accumulates Ring-3 user execution time (`delta_ns`) for `pid`.
#[inline]
pub fn record_proc_user_slice(pid: u32, delta_ns: u64) {
    if pid == 0 || delta_ns == 0 {
        return;
    }
    let mut g = PROC_CPU_ACCOUNTING.lock();
    let e = g.entry(pid).or_default();
    e.user_ns = e.user_ns.saturating_add(delta_ns);
}

/// Accumulates kernel syscall execution time (`delta_ns`) for `pid`.
#[inline]
pub fn record_proc_sys_slice(pid: u32, delta_ns: u64) {
    if pid == 0 || delta_ns == 0 {
        return;
    }
    let mut g = PROC_CPU_ACCOUNTING.lock();
    let e = g.entry(pid).or_default();
    e.sys_ns = e.sys_ns.saturating_add(delta_ns);
}

/// Records a voluntary (`involuntary == false`) or involuntary (`involuntary == true`)
/// context switch for `pid`.
#[inline]
pub fn record_proc_ctx_switch(pid: u32, involuntary: bool) {
    if pid == 0 {
        return;
    }
    let mut g = PROC_CPU_ACCOUNTING.lock();
    let e = g.entry(pid).or_default();
    if involuntary {
        e.nivcsw = e.nivcsw.saturating_add(1);
    } else {
        e.nvcsw = e.nvcsw.saturating_add(1);
    }
}

/// Returns `(user_ns, sys_ns, nvcsw, nivcsw)` for `pid` when real scheduler accounting exists.
#[inline]
pub fn get_proc_cpu_accounting(pid: u32) -> Option<(u64, u64, u64, u64)> {
    if pid == 0 {
        return None;
    }
    let g = PROC_CPU_ACCOUNTING.lock();
    let e = g.get(&pid)?;
    if e.user_ns == 0 && e.sys_ns == 0 && e.nvcsw == 0 && e.nivcsw == 0 {
        return None;
    }
    Some((e.user_ns, e.sys_ns, e.nvcsw, e.nivcsw))
}
