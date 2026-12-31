#![forbid(unsafe_code)]

//! XNU `workq_lock_spin(wq)` Per-Process Fast Workqueue Engine
//! (`xnu/bsd/pthread/pthread_workqueue.c` + `xnu/osfmk/kern/processor.c` `processor->next_thread`).
//!
//! Handles steady-state `WQOPS_QUEUE_REQTHREADS` / `WQOPS_QUEUE_REQTHREADS2` and
//! `WQOPS_THREAD_RETURN` for initialized `PlainWorker`s using ONLY the per-process
//! `BsdProcess::workq_fast` ticket lock and per-CPU `PER_CPU_DIRECT_HANDOFF[cpu]` mailboxes,
//! completely bypassing `GLOBAL_PREEMPT_SCHED.lock()` during `WindowServer` / `CA::OGL::SW`
//! `dispatch_apply` bursts!

use super::super::smp_preempt::decode_wq_qos_and_overcommit;
use super::MAX_ACTIVE_WORKQ_SLOTS_PER_PROC;
use crate::proc::{FastPlainReq, FastWqSlot, FastWqSlotState};
use crate::psynch_consts::*;
use crate::sched::{ap_preempt, record_fast_path_syscalls, smp_preempt};
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use rxnu_hal::arch::{current_cpu_slot, SavedRing3Context, SyscallAction, SyscallFrame};

#[inline]
fn build_plain_reuse_ctx(
    wqthread_rip: u64,
    cr3_phys: u64,
    slot: &FastWqSlot,
    req: FastPlainReq,
) -> SavedRing3Context {
    let (qos, overcommit) = decode_wq_qos_and_overcommit(req.prio);
    let mode_flags = if req.cooperative {
        WQ_FLAG_THREAD_COOPERATIVE | qos
    } else {
        overcommit | qos
    };
    let full_flags = WQ_FLAG_THREAD_TSD_BASE_SET
        | WQ_FLAG_THREAD_NEWSPI
        | WQ_FLAG_THREAD_PRIO_QOS
        | WQ_FLAG_THREAD_REUSE
        | mode_flags;
    let mut ctx =
        SavedRing3Context::new_entry(wqthread_rip, slot.initial_rsp, slot.self_va, cr3_phys);
    ctx.rdi = slot.self_va;
    ctx.rsi = slot.kport as u64;
    ctx.rdx = slot.stacklow_va;
    ctx.rcx = 0;
    ctx.r8 = full_flags;
    ctx.r9 = 0;
    ctx.rflags |= 0x200;
    ctx.user_gs_base = slot.self_va + 0xe0;
    ctx
}

/// Attempts to service `SYS_WORKQ_KERNRETURN` (`WQOPS_THREAD_RETURN`, `WQOPS_QUEUE_REQTHREADS`,
/// `WQOPS_QUEUE_REQTHREADS2`) exclusively under `proc.workq_fast.lock()` without touching
/// `GLOBAL_PREEMPT_SCHED.lock()`. Returns `None` to fall back transparently to the full scheduler
/// path (e.g. spawning a new worker thread, pending signals, non-plain kevent/workloop workers,
/// compaction in progress, or all CPUs occupied by other processes).
pub(crate) fn try_fast_workq_kernreturn(frame: &SyscallFrame) -> Option<SyscallAction> {
    let op = frame.arg0_rdi as i32;
    if !matches!(
        op,
        WQOPS_THREAD_RETURN | WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2
    ) {
        return None;
    }
    if !ap_preempt::is_ap_preempt_session_active() {
        return None;
    }
    let _fq_guard = ap_preempt::enter_fast_wq()?;
    let proc = ap_preempt::lookup_current_cpu_active_proc()?;
    if !proc.workq_fast_active.load(Ordering::Acquire)
        || proc.is_exiting()
        || proc.task.is_suspended()
        || crate::signal::has_any_pending_signal_globally()
        || !proc.task.is_single_user_null_bootstrap()
        || !proc.psynch.is_workq_opened()
    {
        return None;
    }
    let wqthread_rip = proc.wqthread_rip_fast();
    let cr3_phys = proc.cr3_phys();
    if wqthread_rip == 0 || cr3_phys == 0 {
        return None;
    }

    let cur_cpu = current_cpu_slot();
    let compact_gen = ap_preempt::task_compact_gen();
    let cur_sig_epoch = proc.nonmain_sigmask_epoch.load(Ordering::Acquire);

    if op == WQOPS_THREAD_RETURN {
        let cur_idx = ap_preempt::cpu_active_task_idx(cur_cpu);
        if cur_idx == usize::MAX {
            return None;
        }
        let mut wq = proc.workq_fast.lock();
        if wq.compact_gen != compact_gen {
            return None;
        }
        let pos = wq.slots.iter().position(|s| s.task_idx == cur_idx)?;
        let slot = wq.slots[pos];
        if slot.sigmask_epoch != cur_sig_epoch || proc.task.is_thread_suspended(slot.tid) {
            return None;
        }
        // 1. O(1) hot-reuse on the exact same CPU & kernel stack — zero global lock, zero IPI!
        if let Some(req) = wq.pending_plain.pop_front() {
            wq.slots[pos].state = FastWqSlotState::Running;
            let ctx = build_plain_reuse_ctx(wqthread_rip, cr3_phys, &slot, req);
            drop(wq);
            record_fast_path_syscalls(1);
            return Some(SyscallAction::SwitchToRing3Context(ctx));
        }
        // 2. If any other task is ready in the global runqueue, fall back so this CPU switches to it.
        if smp_preempt::has_global_ready_hint() {
            return None;
        }
        // 3. Fast-park: publish `IDLE_TASK_IDX` BEFORE releasing `proc.workq_fast` so `try_claim`
        //    will only target this CPU after `ap_preempt_worker_entry` reaches `ADAPTIVE_IDLE_POLL`.
        ap_preempt::set_cpu_active_task_idx(cur_cpu, usize::MAX);
        wq.slots[pos].state = FastWqSlotState::Parked;
        drop(wq);
        record_fast_path_syscalls(1);
        return Some(SyscallAction::ExitRing3Session(0));
    }

    // `WQOPS_QUEUE_REQTHREADS` / `WQOPS_QUEUE_REQTHREADS2`
    let arg2 = frame.arg2_rdx as i32;
    let arg3 = frame.arg3_r10 as i32;
    let is_overcommit = ((arg3 as u32) & 0x8000_0000) != 0;
    let cooperative = op == WQOPS_QUEUE_REQTHREADS2
        || ((arg3 as u32) & PTHREAD_PRIORITY_COOPERATIVE_FLAG) != 0;
    let cap_cpus = rxnu_hal::apic::online_cpu_count().max(1) as usize;

    let mut wake_mask = 0u64;
    {
        let mut wq = proc.workq_fast.lock();
        if wq.compact_gen != compact_gen || wq.slots.is_empty() {
            return None;
        }
        let mut active_plain = 0usize;
        let mut parked_eligible = 0usize;
        for s in &wq.slots {
            match s.state {
                FastWqSlotState::Running => active_plain += 1,
                FastWqSlotState::Parked
                    if s.sigmask_epoch == cur_sig_epoch
                        && !proc.task.is_thread_suspended(s.tid) =>
                {
                    parked_eligible += 1;
                }
                _ => {}
            }
        }
        // Enqueue count with per-`(prio, cooperative)` bucket coalescing matching XNU `workq_reqthreads`.
        let req_n = if !is_overcommit {
            let want = (arg2.max(1) as usize).min(cap_cpus);
            let same_bucket = wq
                .pending_plain
                .iter()
                .filter(|r| r.prio == arg3 && r.cooperative == cooperative)
                .count();
            want.saturating_sub(same_bucket)
        } else {
            (arg2.max(1) as usize).min(8)
        };
        if req_n == 0 && wq.pending_plain.is_empty() {
            drop(wq);
            record_fast_path_syscalls(1);
            return Some(SyscallAction::ReturnToUser(0));
        }

        // Need to spawn new worker thread(s) to meet requested concurrency (ignoring `Blocked`
        // slots, matching XNU `workq_constrain_thread_count`)? Fall back cleanly to
        // `GLOBAL_PREEMPT_SCHED` BEFORE mutating `wq.pending_plain`.
        // Note: the caller itself already occupies 1 CPU, so for steady-state non-overcommit
        // bursts once `wq.slots` already holds `>= cap_cpus` slots (or covers `cap_cpus - 1`
        // concurrent peers) and at least one worker is active or parked, serve 100% on the
        // lock-free per-process fast path without ever hitting `GLOBAL_PREEMPT_SCHED.lock()`!
        let total_want_now = wq.pending_plain.len().saturating_add(req_n);
        let need_spawn = if is_overcommit {
            parked_eligible == 0 && wq.slots.len() < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC
        } else {
            let max_peer_workers = cap_cpus.saturating_sub(1).max(1);
            let target_additional = max_peer_workers
                .saturating_sub(active_plain)
                .min(total_want_now);
            let below_cap_pool = wq.slots.len() < max_peer_workers && parked_eligible < target_additional;
            let all_slots_blocked = active_plain == 0
                && parked_eligible == 0
                && wq.slots.len() < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC;
            below_cap_pool || all_slots_blocked
        };
        if need_spawn {
            return None;
        }

        let mut pushed = 0usize;
        for _ in 0..req_n {
            if wq.pending_plain.len() < MAX_ACTIVE_WORKQ_SLOTS_PER_PROC {
                wq.pending_plain.push_back(FastPlainReq {
                    prio: arg3,
                    cooperative,
                });
                pushed += 1;
            }
        }

        // Directly hand off eligible requests to idle APs via `PER_CPU_DIRECT_HANDOFF[slot]`.
        let mut running_workers = active_plain;
        let mut handed_any = 0usize;
        loop {
            let next_req_idx = wq.pending_plain.iter().position(|r| {
                ((r.prio as u32) & 0x8000_0000) != 0 || active_plain < cap_cpus
            });
            let Some(req_i) = next_req_idx else {
                break;
            };
            let Some(slot_i) = wq.slots.iter().position(|s| {
                s.state == FastWqSlotState::Parked
                    && s.sigmask_epoch == cur_sig_epoch
                    && !proc.task.is_thread_suspended(s.tid)
            }) else {
                break;
            };
            let slot = wq.slots[slot_i];
            let req = wq.pending_plain[req_i];
            let ctx = build_plain_reuse_ctx(wqthread_rip, cr3_phys, &slot, req);
            let Some((target_cpu, needs_ipi)) = ap_preempt::try_claim_idle_ap_and_handoff(
                cur_cpu,
                slot.task_idx,
                slot.tid,
                ctx,
                Arc::clone(&proc),
            ) else {
                // No idle AP right now: if ZERO of our own workers are running AND we haven't
                // handed off any worker yet, undo our push and fall back to `GLOBAL_PREEMPT_SCHED`
                // so a worker enters `ready_bitmap` and cannot starve!
                if running_workers == 0 && handed_any == 0 {
                    for _ in 0..pushed {
                        let _ = wq.pending_plain.pop_back();
                    }
                    return None;
                }
                break;
            };
            let _ = wq.pending_plain.remove(req_i);
            pushed = pushed.saturating_sub(1);
            wq.slots[slot_i].state = FastWqSlotState::Running;
            running_workers += 1;
            handed_any += 1;
            if ((req.prio as u32) & 0x8000_0000) == 0 {
                active_plain += 1;
            }
            if needs_ipi {
                wake_mask |= 1u64 << target_cpu;
            }
        }
    }

    if wake_mask != 0 {
        let _ = rxnu_hal::smp_tlb::wake_aps_on_mask(wake_mask);
    }
    record_fast_path_syscalls(1);
    Some(SyscallAction::ReturnToUser(0))
}
