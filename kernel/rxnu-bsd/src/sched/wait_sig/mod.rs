#![forbid(unsafe_code)]

//! Recoverable User-Mode CPU Exception -> Signal Handler / Process Termination Bridge,
//! Signal Frame Construction, `sigsuspend` Mask Tracking, Mach Semaphore, and Sleep-Restart Engine.

mod sem_trap;
mod sleep_sem;

mod p63_ext;

pub(crate) use p63_ext::*;
pub(crate) use sem_trap::*;
pub(crate) use sleep_sem::*;

use super::*;
use crate::signal::{
    cpu_exception_to_darwin_signal, sig_bit, SigActionEntry, SignalDisposition, UContextWire,
    UNBLOCKABLE_SIG_MASK,
};
use rxnu_hal::arch::UserExceptionAction;

const SIGSUSPEND_MASK_SHARDS: usize = 16;

#[repr(align(64))]
struct SigSuspendMaskShard(rxnu_hal::sync::IrqRwLock<BTreeMap<(u32, u64), u32>>);

impl SigSuspendMaskShard {
    const fn new() -> Self {
        Self(rxnu_hal::sync::IrqRwLock::new(BTreeMap::new()))
    }
}

static ACTIVE_SIGSUSPEND_MASKS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline]
const fn sigsuspend_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn sigsuspend_shard_idx(pid: u32, tid: u64) -> usize {
    let key = (pid as u64) ^ tid.rotate_left(17);
    (sigsuspend_splitmix64(key) as usize) & (SIGSUSPEND_MASK_SHARDS - 1)
}

static SIGSUSPEND_TEMP_MASKS: [SigSuspendMaskShard; SIGSUSPEND_MASK_SHARDS] = [
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
    SigSuspendMaskShard::new(),
];

#[inline]
pub(crate) fn set_sigsuspend_temp_mask(pid: u32, tid: u64, eff_temp: u32) {
    let idx = sigsuspend_shard_idx(pid, tid);
    if SIGSUSPEND_TEMP_MASKS[idx]
        .0
        .write()
        .insert((pid, tid), eff_temp & !UNBLOCKABLE_SIG_MASK)
        .is_none()
    {
        ACTIVE_SIGSUSPEND_MASKS.fetch_add(1, Ordering::Release);
    }
}

#[inline]
pub(crate) fn clear_sigsuspend_temp_mask(pid: u32, tid: u64) {
    if ACTIVE_SIGSUSPEND_MASKS.load(Ordering::Acquire) == 0 {
        return;
    }
    let idx = sigsuspend_shard_idx(pid, tid);
    if SIGSUSPEND_TEMP_MASKS[idx].0.write().remove(&(pid, tid)).is_some() {
        ACTIVE_SIGSUSPEND_MASKS.fetch_sub(1, Ordering::Release);
    }
}

#[inline]
pub fn sigsuspend_temp_mask_for_thread(pid: u32, tid: u64) -> Option<u32> {
    if ACTIVE_SIGSUSPEND_MASKS.load(Ordering::Acquire) == 0 {
        return None;
    }
    let idx = sigsuspend_shard_idx(pid, tid);
    SIGSUSPEND_TEMP_MASKS[idx].0.read().get(&(pid, tid)).copied()
}

#[inline]
pub(crate) const fn is_sig_wait_restart_num(raw_num: u64) -> bool {
    matches!(raw_num, 0x0200_006F | 0x0200_019A | 0x0200_014A | 0x0200_01A6)
}

#[inline]
pub(crate) const fn is_mach_rcv_restart_num(raw_num: u64) -> bool {
    matches!(raw_num, 0x0100_001F | 0x0100_0020)
}

#[inline]
pub(crate) fn mach_rcv_port_ready(proc: &BsdProcess, port_raw: u32) -> bool {
    let rp = rxnu_mach::PortName(port_raw);
    let ipc = proc.task.ipc.read();
    !ipc.is_active_receive_or_pset(rp) || ipc.has_pending_messages_on_port_or_pset(rp)
}

/// Converts a `rip - 2` in-flight syscall-restart context to an post-`syscall` `EINTR` (or
/// `MACH_RCV_INTERRUPTED`) return context before building an asynchronous signal frame on top of it.
pub fn prepare_interrupted_restart_ctx_for_signal(task: &mut ScheduledProcess, sa_flags: i32) {
    if task.io_wait_deadline_ns.is_none() || task.sleep_is_post_syscall {
        return;
    }
    let sa_restart = (sa_flags & crate::macos_cli_go_py_consts::SA_RESTART) != 0;
    match decode_xnu_syscall(task.ctx.rax) {
        XnuSyscall::UnixBsd(
            num @ (SYS_SELECT
            | SYS_SELECT_NOCANCEL
            | SYS_PSELECT
            | SYS_PSELECT_NOCANCEL
            | SYS_POLL
            | SYS_POLL_NOCANCEL
            | crate::syscall::SYS_KEVENT
            | crate::syscall::SYS_KEVENT64
            | crate::syscall::SYS_SIGSUSPEND
            | crate::syscall::SYS_SIGSUSPEND_NOCANCEL),
        ) => {
            if matches!(
                num,
                crate::syscall::SYS_SIGSUSPEND | crate::syscall::SYS_SIGSUSPEND_NOCANCEL
            ) {
                clear_sigsuspend_temp_mask(task.proc.pid, task.tid);
            }
            task.ctx.rip = task.ctx.rip.wrapping_add(2);
            task.ctx.rax = Errno::Eintr.code() as u64;
            task.ctx.rflags |= 1u64;
            task.io_wait_deadline_ns = None;
        }
        XnuSyscall::UnixBsd(
            SYS_READ
            | SYS_READ_NOCANCEL
            | SYS_READV
            | SYS_READV_NOCANCEL
            | crate::syscall::SYS_PREAD
            | crate::syscall::SYS_PREAD_NOCANCEL
            | crate::syscall::SYS_PREADV
            | crate::syscall::SYS_PREADV_NOCANCEL
            | crate::syscall::SYS_WRITE
            | crate::syscall::SYS_WRITE_NOCANCEL
            | crate::syscall::SYS_WRITEV
            | crate::syscall::SYS_WRITEV_NOCANCEL
            | crate::syscall::SYS_PWRITE
            | crate::syscall::SYS_PWRITE_NOCANCEL
            | crate::syscall::SYS_PWRITEV
            | crate::syscall::SYS_PWRITEV_NOCANCEL
            | crate::syscall::SYS_GUARDED_WRITE_NP
            | crate::syscall::SYS_GUARDED_PWRITE_NP
            | crate::syscall::SYS_GUARDED_WRITEV_NP
            | SYS_RECVFROM
            | SYS_RECVFROM_NOCANCEL
            | SYS_RECVMSG
            | SYS_RECVMSG_NOCANCEL
            | crate::syscall::SYS_RECVMSG_X
            | crate::syscall::SYS_SENDTO
            | crate::syscall::SYS_SENDTO_NOCANCEL
            | crate::syscall::SYS_SENDMSG
            | crate::syscall::SYS_SENDMSG_NOCANCEL
            | crate::syscall::SYS_SENDMSG_X
            | crate::syscall::SYS_SENDFILE
            | SYS_ACCEPT
            | SYS_ACCEPT_NOCANCEL,
        ) if !sa_restart => {
            task.ctx.rip = task.ctx.rip.wrapping_add(2);
            task.ctx.rax = Errno::Eintr.code() as u64;
            task.ctx.rflags |= 1u64;
            task.io_wait_deadline_ns = None;
        }
        XnuSyscall::MachTrap(
            rxnu_hal::arch::MACH_TRAP_MACH_MSG
            | rxnu_hal::arch::MACH_TRAP_MACH_MSG_OVERWRITE
            | rxnu_hal::arch::MACH_TRAP_MACH_MSG2,
        ) => {
            if (task.ctx.rsi & 0x0400) != 0 {
                task.ctx.rip = task.ctx.rip.wrapping_add(2);
                task.ctx.rax = 0x1000_4005;
                task.ctx.rflags &= !1u64;
                task.io_wait_deadline_ns = None;
            }
        }
        _ => {}
    }
}

pub(crate) fn task_has_sigsuspend_wake(
    proc: &BsdProcess,
    tid: u64,
    raw_num: u64,
    ctx_rdi: u64,
) -> bool {
    let eff_opt = sigsuspend_temp_mask_for_thread(proc.pid, tid).or_else(|| {
        matches!(raw_num, 0x0200_006F | 0x0200_019A)
            .then_some((ctx_rdi as u32) & !UNBLOCKABLE_SIG_MASK)
    });
    let sigs = proc.signals.read();
    if sigs.has_deliverable_for_thread(proc.pid, tid) {
        return true;
    }
    if let Some(eff) = eff_opt {
        if (sigs.pending_mask & !eff) != 0
            || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                .has_thread_pending_signal(proc.pid, tid, eff)
        {
            return true;
        }
    }
    matches!(raw_num, 0x0200_014A | 0x0200_01A6) && sigs.has_any_pending_raw()
}

#[allow(dead_code)]
#[inline]
pub(crate) fn current_sched_tid_for_proc(proc: &BsdProcess) -> u64 {
    GLOBAL_PREEMPT_SCHED
        .lock()
        .as_ref()
        .and_then(|s| s.tasks.get(s.active_idx()).filter(|t| t.proc.pid == proc.pid).map(|t| t.tid))
        .unwrap_or_else(|| proc.main_tid())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ring3_signal_handler_context_for_thread(
    proc: &BsdProcess,
    tid: u64,
    signo: u32,
    act: &SigActionEntry,
    trapno: u16,
    err_code: u32,
    fault_addr: u64,
    si_code: i32,
    saved_ctx: SavedRing3Context,
) -> Option<SavedRing3Context> {
    let is_main = tid == proc.main_tid();
    let is_native = proc.task.is_single_user_null_bootstrap();
    let darwin_abi_flags = crate::macos_cli_go_py_consts::SA_ONSTACK
        | crate::macos_cli_go_py_consts::SA_SIGINFO
        | crate::macos_cli_go_py_consts::SA_USERTRAMP
        | crate::macos_cli_go_py_consts::SA_64REGSET;
    if is_native || act.tramp_rip != 0 || (act.sa_flags & darwin_abi_flags) != 0 {
        let prev_mask = proc.signals.read().blocked_mask_for_thread(tid);
        let built = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .build_signal_delivery_frame(
                proc.pid, tid, signo, act.sa_flags, act.sa_mask, prev_mask,
                act.handler_rip, act.tramp_rip, trapno, err_code, fault_addr, si_code, &saved_ctx,
            )
            .ok()?;
        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(built.mcontext_va, &built.mcontext_bytes).ok()?;
            vm.write_user_bytes(built.ucontext_va, &built.ucontext_bytes).ok()?;
            vm.write_user_bytes(built.siginfo_va, &built.siginfo_bytes).ok()?;
            let _ = vm.write_user_bytes(built.return_slot_va, &0u64.to_le_bytes());
        }
        proc.signals
            .lock()
            .set_blocked_mask_for_thread(tid, is_main, built.next_blocked_mask);
        return Some(built.entry_ctx);
    }
    let cr3 = proc.cr3_phys();
    let gs_now = saved_ctx.user_gs_base;
    let prev_mask = {
        let mut sigs = proc.signals.lock();
        let pm = sigs.blocked_mask_for_thread(tid);
        let next_mask = if (act.sa_flags & crate::macos_cli_go_py_consts::SA_NODEFER) != 0 {
            pm | act.sa_mask
        } else {
            pm | act.sa_mask | sig_bit(signo)
        };
        sigs.set_blocked_mask_for_thread(tid, is_main, next_mask);
        pm
    };
    let uctx_bytes = UContextWire { ctx: saved_ctx, prev_blocked_mask: prev_mask }.encode();
    let uctx_va = (saved_ctx.rsp.saturating_sub((UContextWire::SIZE as u64) + 256)) & !0xFu64;
    let siginfo_va = (uctx_va.saturating_sub(112)) & !0xFu64;
    let sig_rsp = (siginfo_va.saturating_sub(16)) & !0xFu64;
    let mut siginfo = [0u8; 104];
    siginfo[0..4].copy_from_slice(&(signo as i32).to_le_bytes());
    {
        let mut vm = proc.task.vm.lock();
        if vm.write_user_bytes(uctx_va, &uctx_bytes).is_err() {
            proc.signals.lock().set_blocked_mask_for_thread(tid, is_main, prev_mask);
            return None;
        }
        let _ = vm.write_user_bytes(siginfo_va, &siginfo);
    }
    let mut sig_ctx =
        SavedRing3Context::new_entry(act.handler_rip, sig_rsp - 8, signo as u64, cr3);
    sig_ctx.rsi = uctx_va;
    sig_ctx.rdx = siginfo_va;
    sig_ctx.user_gs_base = gs_now;
    Some(sig_ctx)
}

pub(super) fn preempt_user_exception_bridge(
    vector: u8,
    error_code: u64,
    fault_addr: u64,
    interrupted_ctx: &SavedRing3Context,
) -> UserExceptionAction {
    let signo = cpu_exception_to_darwin_signal(vector);
    let mut g = GLOBAL_PREEMPT_SCHED.lock();
    let Some(sched) = g.as_mut() else { return UserExceptionAction::Unhandled };
    let cur = sched.active_idx();
    if cur >= sched.tasks.len() {
        return UserExceptionAction::Unhandled;
    }
    if matches!(sched.tasks[cur].state, SchedProcState::Exited(_))
        || sched.tasks[cur].proc.is_exiting()
    {
        sched.tasks[cur].io_wait_deadline_ns = None;
        if !matches!(sched.tasks[cur].state, SchedProcState::Exited(_)) {
            sched.tasks[cur].state = SchedProcState::Exited(0);
            sched.note_has_exited_tasks();
        }
        return match sched.switch_to_next_ready_or_park_cpu(cur) {
            SyscallAction::SwitchToRing3Context(next_ctx) => UserExceptionAction::SwitchTo(next_ctx),
            SyscallAction::ExitRing3Session(rc) => UserExceptionAction::ExitSession(rc),
            _ => UserExceptionAction::ExitSession(0),
        };
    }
    let cur_tid = sched.tasks[cur].tid;
    let proc = Arc::clone(&sched.tasks[cur].proc);
    let _ = proc.signals.lock().post_signal(signo);
    let disp = proc.signals.lock().take_next_disposition_for_thread(proc.pid, cur_tid);
    if let Some(SignalDisposition::InvokeHandler { sig, action }) = disp {
        if let Some(mut sig_ctx) = build_ring3_signal_handler_context_for_thread(
            &proc, cur_tid, sig, &action, vector as u16, error_code as u32, fault_addr, 1, *interrupted_ctx,
        ) {
            sig_ctx.rflags |= 0x200;
            sched.tasks[cur].ctx = sig_ctx;
            return UserExceptionAction::SwitchTo(sig_ctx);
        }
    }
    debug_hooks::log_fatal_user_crash(
        &proc,
        cur_tid,
        vector,
        error_code,
        fault_addr,
        signo,
        interrupted_ctx,
    );
    match sched.terminate_current_entry(-(signo as i32), true) {
        SyscallAction::SwitchToRing3Context(next_ctx) => UserExceptionAction::SwitchTo(next_ctx),
        SyscallAction::ExitRing3Session(rc) => UserExceptionAction::ExitSession(rc),
        _ => UserExceptionAction::ExitSession(-(signo as i64)),
    }
}
