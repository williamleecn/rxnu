#![forbid(unsafe_code)]

//! Live Scheduler Thread Introspection, Frida Remote-Thread Injection Hooks,
//! and Structured `[RXNU-CRASH]` User-Exception Dumper.

use super::*;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::arch::{USER_CS64_RPL3, USER_DS64_RPL3, USER_RFLAGS_IF_ENABLED, USER_RFLAGS_SAFE_MASK};
use rxnu_mig_iokit::LiveThreadState64;

fn saved_ctx_to_live_state64(ctx: &SavedRing3Context) -> LiveThreadState64 {
    LiveThreadState64 {
        rax: ctx.rax,
        rbx: ctx.rbx,
        rcx: ctx.rcx,
        rdx: ctx.rdx,
        rdi: ctx.rdi,
        rsi: ctx.rsi,
        rbp: ctx.rbp,
        rsp: ctx.rsp,
        r8: ctx.r8,
        r9: ctx.r9,
        r10: ctx.r10,
        r11: ctx.r11,
        r12: ctx.r12,
        r13: ctx.r13,
        r14: ctx.r14,
        r15: ctx.r15,
        rip: ctx.rip,
        rflags: ctx.rflags,
        cs: USER_CS64_RPL3,
        fs: 0,
        gs: 0,
    }
}

fn apply_live_state64_to_ctx(ctx: &mut SavedRing3Context, st: &LiveThreadState64) {
    ctx.rax = st.rax;
    ctx.rbx = st.rbx;
    ctx.rcx = st.rcx;
    ctx.rdx = st.rdx;
    ctx.rdi = st.rdi;
    ctx.rsi = st.rsi;
    ctx.rbp = st.rbp;
    ctx.rsp = st.rsp;
    ctx.r8 = st.r8;
    ctx.r9 = st.r9;
    ctx.r10 = st.r10;
    ctx.r11 = st.r11;
    ctx.r12 = st.r12;
    ctx.r13 = st.r13;
    ctx.r14 = st.r14;
    ctx.r15 = st.r15;
    ctx.rip = st.rip;
    ctx.cs = USER_CS64_RPL3;
    ctx.ss = USER_DS64_RPL3;
    ctx.rflags = (st.rflags & USER_RFLAGS_SAFE_MASK) | USER_RFLAGS_IF_ENABLED;
}

/// Returns ALL live non-exited thread IDs belonging to `pid` (main thread first).
pub fn list_live_task_threads(pid: u32) -> Vec<u64> {
    let g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_ref() else {
        return Vec::new();
    };
    let mut main_tids = Vec::new();
    let mut worker_tids = Vec::new();
    for t in &sched.tasks {
        if t.proc.pid == pid && !matches!(t.state, SchedProcState::Exited(_)) {
            if t.is_main_thread {
                main_tids.push(t.tid);
            } else {
                worker_tids.push(t.tid);
            }
        }
    }
    main_tids.extend(worker_tids);
    main_tids
}

/// Reads the full 16-GPR + RIP/RFLAGS state of `(pid, tid)` from `GLOBAL_PREEMPT_SCHED`.
pub fn get_live_thread_full_state(pid: u32, tid: u64) -> Option<LiveThreadState64> {
    let g = GLOBAL_PREEMPT_SCHED.lock();
    let sched = g.as_ref()?;
    let t = sched
        .tasks
        .iter()
        .find(|t| {
            t.proc.pid == pid && t.tid == tid && !matches!(t.state, SchedProcState::Exited(_))
        })
        .or_else(|| {
            sched.tasks.iter().find(|t| {
                t.proc.pid == pid
                    && t.is_main_thread
                    && !matches!(t.state, SchedProcState::Exited(_))
            })
        })?;
    Some(saved_ctx_to_live_state64(&t.ctx))
}

/// Mutates all 16 GPRs + RIP/RFLAGS of `(pid, tid)` in `GLOBAL_PREEMPT_SCHED` while preserving CR3/CS/SS/TLS.
pub fn set_live_thread_full_state(pid: u32, tid: u64, st: &LiveThreadState64) -> bool {
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        return false;
    };
    let Some(t) = sched.tasks.iter_mut().find(|t| {
        t.proc.pid == pid && t.tid == tid && !matches!(t.state, SchedProcState::Exited(_))
    }) else {
        return false;
    };
    apply_live_state64_to_ctx(&mut t.ctx, st);
    true
}

/// Creates a new Mach thread inside live target process `pid` (`MIG 3411`/`3412`).
///
/// Uses two-phase locking so `proc.signals`/`proc.threads` are never acquired while holding
/// `GLOBAL_PREEMPT_SCHED`.
pub fn create_remote_thread(
    pid: u32,
    state_opt: Option<&LiveThreadState64>,
    start_running: bool,
) -> Option<u64> {
    let proc = {
        let g = GLOBAL_PREEMPT_SCHED.lock();
        let sched = g.as_ref()?;
        sched
            .tasks
            .iter()
            .find(|t| t.proc.pid == pid && !matches!(t.state, SchedProcState::Exited(_)))
            .map(|t| Arc::clone(&t.proc))?
    };

    let new_tid = proc.next_tid.fetch_add(1, Ordering::AcqRel);
    let cr3 = proc.cr3_phys();
    let mut ctx = SavedRing3Context::new_entry(0, 0, 0, cr3);
    if let Some(st) = state_opt {
        apply_live_state64_to_ctx(&mut ctx, st);
    }
    ctx = ctx.sanitized_for_ring3();

    proc.register_thread(new_tid, 0);
    proc.signals
        .lock()
        .inherit_thread_mask_on_create(proc.main_tid(), new_tid);
    if !start_running {
        proc.task.suspend_thread(new_tid);
    }

    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else {
        proc.signals.lock().remove_thread_mask(new_tid);
        return None;
    };
    let idx = sched.push_task(ScheduledProcess {
        proc,
        tid: new_tid,
        is_main_thread: false,
        ctx,
        state: SchedProcState::Ready,
        preemptions_taken: 0,
        syscalls_made: 0,
        io_wait_deadline_ns: None,
        sleep_is_post_syscall: false,
    });
    sched.smp_balancer.note_ready_idx(idx);
    if start_running {
        note_sched_async_wake();
        sched.notify_idle_aps_if_ready();
    }
    Some(new_tid)
}

/// Marks a target thread as `Exited(0)` on `MIG 3600` (`thread_terminate`) and cleans thread masks.
pub fn terminate_remote_thread(pid: u32, tid: u64) -> bool {
    let proc_opt = {
        let mut g = GLOBAL_PREEMPT_SCHED.lock();
        let Some(sched) = g.as_mut() else {
            return false;
        };
        let mut found = None;
        for t in &mut sched.tasks {
            if t.proc.pid == pid && t.tid == tid && !matches!(t.state, SchedProcState::Exited(_)) {
                t.state = SchedProcState::Exited(0);
                found = Some(Arc::clone(&t.proc));
                break;
            }
        }
        if found.is_some() {
            sched.workq_pool.remove(&tid);
            sched.note_has_exited_tasks();
            note_sched_async_wake();
        }
        found
    };
    if let Some(proc) = proc_opt {
        proc.signals.lock().remove_thread_mask(tid);
        wait_sig::clear_sigsuspend_temp_mask(pid, tid);
        true
    } else {
        false
    }
}

/// Wakes idle APs promptly when `thread_resume` / `task_resume` unblocks a thread.
pub fn resume_remote_thread(_pid: u32, _tid: u64) {
    note_sched_async_wake();
    if let Some(sched) = GLOBAL_PREEMPT_SCHED.lock().as_ref() {
        sched.notify_idle_aps_if_ready();
    }
}

/// Registers all live scheduler debug & Frida-injection callbacks with `IokitMigServer`.
pub fn register_all_debug_mig_hooks() {
    rxnu_mig_iokit::IokitMigServer::register_live_task_threads_hook(list_live_task_threads);
    rxnu_mig_iokit::IokitMigServer::register_live_full_thread_state_hooks(
        get_live_thread_full_state,
        set_live_thread_full_state,
    );
    rxnu_mig_iokit::IokitMigServer::register_remote_thread_create_hook(create_remote_thread);
    rxnu_mig_iokit::IokitMigServer::register_remote_thread_lifecycle_hooks(
        terminate_remote_thread,
        resume_remote_thread,
    );
}

/// Emits a structured, machine-parseable `[RXNU-CRASH]` block with up to 24 RBP frames
/// and up to 1024-byte UTF-8 exception strings from `rax`/`rdi` on any fatal user exception.
pub(crate) fn log_fatal_user_crash(
    proc: &BsdProcess,
    cur_tid: u64,
    vector: u8,
    error_code: u64,
    fault_addr: u64,
    signo: u32,
    ctx: &SavedRing3Context,
) {
    let mut frames = String::new();
    let mut reg_strs = format!(
        "rax=0x{:x} rbx=0x{:x} rcx=0x{:x} rdx=0x{:x} rdi=0x{:x} rsi=0x{:x}",
        ctx.rax, ctx.rbx, ctx.rcx, ctx.rdx, ctx.rdi, ctx.rsi
    );
    {
        let mut vm = proc.task.vm.lock();
        let mut fp = ctx.rbp;
        for depth in 0..24 {
            if fp < 0x1000 || (fp & 0x7) != 0 {
                break;
            }
            let Ok(fb) = vm.read_user_bytes(fp, 16) else { break };
            let next_fp = u64::from_le_bytes(fb[0..8].try_into().unwrap_or([0; 8]));
            let ret_ip = u64::from_le_bytes(fb[8..16].try_into().unwrap_or([0; 8]));
            if depth > 0 {
                frames.push(' ');
            }
            frames.push_str(&format!("0x{:x}", ret_ip));
            if next_fp <= fp || next_fp.saturating_sub(fp) > 0x20_0000 {
                break;
            }
            fp = next_fp;
        }
        if ctx.rip >= 0x1000 {
            if let Ok(ib) = vm.read_user_bytes(ctx.rip, 8) {
                reg_strs.push_str(&format!(
                    " op={:02x}{:02x}{:02x}{:02x}_{:02x}{:02x}{:02x}{:02x}",
                    ib[0], ib[1], ib[2], ib[3], ib[4], ib[5], ib[6], ib[7]
                ));
            }
        }
        if ctx.rsp >= 0x1000 {
            if let Ok(sb) = vm.read_user_bytes(ctx.rsp, 16) {
                let r0 = u64::from_le_bytes(sb[0..8].try_into().unwrap_or([0; 8]));
                let r1 = u64::from_le_bytes(sb[8..16].try_into().unwrap_or([0; 8]));
                reg_strs.push_str(&format!(" ret0=0x{:x} ret1=0x{:x}", r0, r1));
            }
        }
        for (rn, rv) in [
            ("rax", ctx.rax), ("rdi", ctx.rdi), ("rsi", ctx.rsi), ("rdx", ctx.rdx),
            ("rcx", ctx.rcx), ("rbx", ctx.rbx), ("r12", ctx.r12), ("r13", ctx.r13),
            ("r14", ctx.r14), ("r15", ctx.r15),
        ] {
            if rv < 0x1000 {
                continue;
            }
            let cap = if rn == "rax" || rn == "rdi" { 1024 } else { 160 };
            let bytes = match vm.read_user_bytes(rv, cap) {
                Ok(b) => b,
                Err(_) => match vm.read_user_bytes(rv, 64) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
            };
            let slice = match bytes.iter().position(|&b| b == 0) {
                Some(n) => &bytes[..n],
                None => &bytes[..],
            };
            if slice.len() >= 3 {
                if let Ok(s) = core::str::from_utf8(slice) {
                    if s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) {
                        reg_strs.push_str(&format!(" {}='{}'", rn, s));
                    }
                }
            }
        }
    }
    let comm = proc.comm.read().clone();
    rxnu_hal::kprintln!(
        "[RXNU-CRASH] pid={} tid=0x{:x} comm='{}' sig={} vec={} err=0x{:x} addr=0x{:x} rip=0x{:x} rsp=0x{:x} rbp=0x{:x} frames=[{}]",
        proc.pid, cur_tid, comm, signo, vector, error_code, fault_addr, ctx.rip, ctx.rsp, ctx.rbp, frames
    );
    rxnu_hal::kprintln!("[RXNU-CRASH] pid={} regs: {}", proc.pid, reg_strs);
}
