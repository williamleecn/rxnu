#![forbid(unsafe_code)]

//! Phase LXV (`M322`, `v64.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `kern.*` Introspection Sysctl Evaluators (`[1, 300..=306]`) and
//! extracted phase control wire-write dispatcher (keeps `syscall/sysctl/mod.rs <= 380` L).

use alloc::vec::Vec;
use rxnu_hal::apic::online_cpu_count;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const KERN_WQ_NTHREADS_MAX: i32 = 512;
pub(super) const KERN_MAXTHREADGROUPS: i32 = 1024;
pub(super) const KERN_IPC_MAXSOCKBUF: i32 = 8_388_608;

/// Evaluates `CTL_KERN` leaves `300..=306` added in Phase LXV (`M322`).
pub(super) fn try_evaluate_kern_p65(proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    match leaf {
        300 => Ok((KERN_WQ_NTHREADS_MAX.to_le_bytes().to_vec(), true)),
        301 => {
            let constrained = (online_cpu_count().max(1) as i32).saturating_mul(4);
            Ok((constrained.to_le_bytes().to_vec(), true))
        }
        302 => Ok((KERN_MAXTHREADGROUPS.to_le_bytes().to_vec(), true)),
        303 => {
            let (num_tasks, _) = crate::vfs::proc_info_fd::count_live_tasks_and_threads(&proc.vfs);
            Ok((num_tasks.to_le_bytes().to_vec(), true))
        }
        304 => {
            let (_, num_threads) =
                crate::vfs::proc_info_fd::count_live_tasks_and_threads(&proc.vfs);
            Ok((num_threads.to_le_bytes().to_vec(), true))
        }
        305 => Ok((1i32.to_le_bytes().to_vec(), true)),
        306 => Ok((KERN_IPC_MAXSOCKBUF.to_le_bytes().to_vec(), true)),
        _ => Err(Errno::Enoent),
    }
}

/// Dispatches 24-byte phase-subsystem sysctl control wire writes (`[1, 209/214/217/219/222]`).
/// Returns `true` if `mib` matched one of those control endpoints.
pub(super) fn try_apply_phase_ctl_wire(
    proc: &BsdProcess,
    mib: &[i32],
    newp: u64,
    newlen: usize,
) -> bool {
    if (mib[0], mib[1]) == (1, 209)
        && newlen >= crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN
    {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase26
                .thread_rt_workgroup
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return true;
    }
    if (mib[0], mib[1]) == (1, 214) && newlen >= crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase27
                .atm_bank_voucher
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return true;
    }
    if (mib[0], mib[1]) == (1, 217) && newlen >= crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase28
                .mk_timer_sem
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return true;
    }
    if (mib[0], mib[1]) == (1, 219)
        && newlen >= crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN
    {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase28
                .dyld_named_entry
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return true;
    }
    if (mib[0], mib[1]) == (1, 222) && newlen >= crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase29
                .mach_clock_rpc
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return true;
    }
    false
}
