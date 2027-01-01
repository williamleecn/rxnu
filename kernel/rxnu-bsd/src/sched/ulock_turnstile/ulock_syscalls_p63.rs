#![forbid(unsafe_code)]

//! Darwin `#96 setpriority`, `#100 getpriority`, `#478 bsdthread_ctl`,
//! and `sysctl kern.ulock_turnstile_summary` (`[1, 144]`) formatter.

use super::super::*;
use alloc::format;
use alloc::string::String;
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::Errno;
use crate::proc::BsdProcess;

/// Handles Darwin `#96 setpriority(which, who, prio)`.
pub fn handle_sys_setpriority(proc: &BsdProcess, tid: u64, frame: &SyscallFrame) -> Result<i64, Errno> {
    let which = frame.arg0_rdi as i32;
    let prio = frame.arg2_rdx as i32;
    match which {
        PRIO_DARWIN_THREAD | PRIO_DARWIN_PROCESS | PRIO_DARWIN_BG => {
            if prio != 0 {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 20);
            } else {
                set_thread_qos_and_base_priority(tid, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0);
            }
            Ok(0)
        }
        PRIO_PROCESS | PRIO_PGRP | PRIO_USER => {
            let clamped_nice = prio.clamp(-20, 20) as i8;
            let base = (BASEPRI_DEFAULT as i32 - clamped_nice as i32).clamp(4, MAXPRI_USER as i32) as u8;
            let _ = proc;
            set_thread_qos_and_base_priority(tid, THREAD_QOS_LEGACY, base, clamped_nice);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}

/// Handles Darwin `#100 getpriority(which, who)`.
pub fn handle_sys_getpriority(_proc: &BsdProcess, tid: u64, frame: &SyscallFrame) -> Result<i64, Errno> {
    let which = frame.arg0_rdi as i32;
    let snap = thread_priority_snapshot(tid);
    match which {
        PRIO_DARWIN_THREAD | PRIO_DARWIN_PROCESS | PRIO_DARWIN_BG => {
            Ok(i64::from(snap.qos_tier == THREAD_QOS_BACKGROUND))
        }
        PRIO_PROCESS | PRIO_PGRP | PRIO_USER => Ok(snap.nice as i64),
        _ => Err(Errno::Einval),
    }
}

/// Handles Darwin `#478 bsdthread_ctl(cmd, arg1, arg2, arg3)`.
pub fn handle_sys_bsdthread_ctl(
    proc: &BsdProcess,
    caller_tid: u64,
    frame: &SyscallFrame,
) -> Result<i64, Errno> {
    let cmd = frame.arg0_rdi;
    let arg1 = frame.arg1_rsi;
    let arg2 = frame.arg2_rdx;
    let arg3 = frame.arg3_r10;

    let resolve_target_tid = |port_or_zero: u64| -> u64 {
        if port_or_zero == 0 {
            return caller_tid;
        }
        let pname = PortName(port_or_zero as u32);
        if let Ok(p) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
            if let KernelObject::Thread { tid, .. } = p.kobject() {
                return *tid;
            }
        }
        caller_tid
    };

    match cmd {
        BSDTHREAD_CTL_QOS_MAX_PARALLELISM => {
            if (arg1 != !0u64 && arg1 > (THREAD_QOS_USER_INTERACTIVE as u64)) || (arg2 & !0x7) != 0 {
                return Err(Errno::Einval);
            }
            Ok(online_cpu_count().max(1) as i64)
        }
        BSDTHREAD_CTL_SET_QOS => {
            let target_tid = resolve_target_tid(arg1);
            let raw_prio = if arg2 >= 0x1000 {
                let mut vm = proc.task.vm.lock();
                if let Ok(b) = vm.read_user_bytes(arg2, 8) {
                    u64::from_le_bytes(b[0..8].try_into().unwrap())
                } else {
                    arg2
                }
            } else {
                arg2
            };
            let qos = ((raw_prio & 0xFF) as u8).min(THREAD_QOS_USER_INTERACTIVE);
            let rel_prio = arg3 as i32;
            let base = qos_tier_to_base_priority(qos, rel_prio);
            if set_thread_qos_and_base_priority_if_changed(target_tid, qos, base, 0) {
                proc.vfs.sync_bsdthread_qos_to_proc_info(proc, target_tid);
            }
            Ok(0)
        }
        BSDTHREAD_CTL_SET_SELF => {
            let qos = ((arg1 & 0xFF) as u8).min(THREAD_QOS_USER_INTERACTIVE);
            if qos > 0 {
                let base = qos_tier_to_base_priority(qos, 0);
                if set_thread_qos_and_base_priority_if_changed(caller_tid, qos, base, 0) {
                    proc.vfs.sync_bsdthread_qos_to_proc_info(proc, caller_tid);
                }
            }
            Ok(0)
        }
        BSDTHREAD_CTL_WORKQ_ALLOW_KILL => {
            let _allow_kill = (arg1 as i32) != 0;
            Ok(0)
        }
        BSDTHREAD_CTL_DISPATCH_APPLY_ATTR | BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK => {
            let _ = (arg1, arg2, arg3);
            Ok(0)
        }
        BSDTHREAD_CTL_GET_QOS => {
            let target_tid = resolve_target_tid(arg1);
            let snap = thread_priority_snapshot(target_tid);
            if proc.task.is_single_user_null_bootstrap() {
                Ok(((snap.qos_tier as i64) << 8) | ((snap.effective_prio() as i64) & 0xFF))
            } else {
                Ok(((snap.effective_prio() as i64) << 24)
                    | ((snap.turnstile_boost_prio as i64) << 16)
                    | ((snap.base_prio as i64) << 8)
                    | (snap.qos_tier as i64))
            }
        }
        BSDTHREAD_CTL_QOS_OVERRIDE_START
        | BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH
        | BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_ADD => {
            let target_tid = resolve_target_tid(arg1);
            let raw = (arg2 & 0xFF) as u8;
            let ovr = if raw <= THREAD_QOS_USER_INTERACTIVE && raw > 0 {
                qos_tier_to_base_priority(raw, 0)
            } else {
                raw.clamp(BASEPRI_DEFAULT, MAXPRI_USER)
            };
            if set_thread_qos_override_priority_if_changed(target_tid, ovr) {
                proc.vfs.sync_bsdthread_qos_to_proc_info(proc, target_tid);
            }
            Ok(0)
        }
        BSDTHREAD_CTL_QOS_OVERRIDE_END
        | BSDTHREAD_CTL_QOS_OVERRIDE_RESET
        | BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_RESET => {
            let target_tid = resolve_target_tid(arg1);
            if set_thread_qos_override_priority_if_changed(target_tid, 0) {
                proc.vfs.sync_bsdthread_qos_to_proc_info(proc, target_tid);
            }
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}

/// Formats `sysctl kern.ulock_turnstile_summary` (`[1, 144]`), aggregating across all 64 shards
/// one shard at a time.
pub fn ulock_turnstile_telemetry_summary() -> String {
    let (active_turnstiles, turnstiles_created, prio_wakes) = aggregate_turnstile_shard_telemetry();
    format!(
        "waits={} wakes={} timeouts={} adaptive_spins={} adaptive_hits={} active_turnstiles={} turnstiles_created={} pi_promotions={} pi_transitive_hops={} pi_demotions={} prio_wakes={} max_boosted_prio={} shards={}",
        ULOCK_WAIT_CALLS.load(Ordering::Relaxed),
        ULOCK_WAKE_CALLS.load(Ordering::Relaxed),
        ULOCK_TIMEOUTS.load(Ordering::Relaxed),
        ULOCK_ADAPTIVE_SPINS.load(Ordering::Relaxed),
        ULOCK_ADAPTIVE_HITS.load(Ordering::Relaxed),
        active_turnstiles,
        turnstiles_created,
        PI_PROMOTIONS.load(Ordering::Relaxed),
        PI_TRANSITIVE_HOPS.load(Ordering::Relaxed),
        PI_DEMOTIONS.load(Ordering::Relaxed),
        prio_wakes,
        MAX_BOOSTED_PRIO.load(Ordering::Relaxed),
        ULOCK_SHARDS,
    )
}
