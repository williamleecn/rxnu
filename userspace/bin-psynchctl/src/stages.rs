//! Contended Multi-Core `psynch` RWLock Test Stages (`Stage 1` & `Stage 2`).

#[path = "helpers.rs"]
mod helpers;

pub(crate) use helpers::{run_cv_prio_stage, run_mutex_pi_stage};

use crate::sys::*;
use core::sync::atomic::{AtomicU64, Ordering};

/// Stage 1: Sole-reader `psynch_rw_rdlock` -> `psynch_rw_upgrade` -> `psynch_rw_yieldwrlock` -> `unlock`.
pub(crate) unsafe fn run_rw_upgrade_stage(arena: &SharedPsynchArena) -> Result<(), i32> {
    let upg_addr = &arena.rw_upgrade_word as *const AtomicU64 as u64;
    let Ok((rd0, _)) = bsd_syscall6(
        SYS_PSYNCH_RW_RDLOCK,
        upg_addr,
        0x0100,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    ) else {
        write_all(2, b"psynchctl: initial rw_rdlock failed\n");
        return Err(2);
    };
    let Ok((upg_bits, _)) = bsd_syscall6(
        SYS_PSYNCH_RW_UPGRADE,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    ) else {
        write_all(2, b"psynchctl: rw_upgrade failed\n");
        return Err(2);
    };
    let _ = bsd_syscall6(
        SYS_PSYNCH_RW_YIELDWRLOCK,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    );
    let _ = bsd_syscall6(
        SYS_PSYNCH_RW_UNLOCK,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    );
    if (rd0 & PTH_RWL_KBIT) == 0
        || (upg_bits & (PTH_RWL_KBIT | PTH_RWL_EBIT)) != (PTH_RWL_KBIT | PTH_RWL_EBIT)
    {
        write_all(2, b"psynchctl: rw_upgrade bits mismatch\n");
        return Err(2);
    }
    Ok(())
}

/// Stage 2: Contended 4-Core `psynch_rw_*` Writer-Preference Anti-Starvation & Atomic `downgrade`.
pub(crate) unsafe fn run_rw_contended_stage(arena: &SharedPsynchArena) -> Result<(), i32> {
    let rw_addr = &arena.rw_word as *const AtomicU64 as u64;

    let Ok((pid_r1, is_child_r1)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(3);
    };
    if is_child_r1 != 0 || pid_r1 == 0 {
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_RDLOCK,
            rw_addr,
            0x0100,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        arena.rw_phase.store(1, Ordering::Release);
        while arena.rw_phase.load(Ordering::Acquire) < 3 {
            sleep_us(2_000);
        }
        sleep_us(15_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0100,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.rw_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }

    let Ok((pid_w1, is_child_w1)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(3);
    };
    if is_child_w1 != 0 || pid_w1 == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.rw_phase.store(2, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_WRLOCK,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.rw_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.rw_order[slot].store(1, Ordering::Release);
        }
        sleep_us(8_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_DOWNGRADE,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        for _ in 0..100 {
            if arena.rw_order_idx.load(Ordering::Acquire) >= 2 {
                break;
            }
            sleep_us(2_000);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.rw_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_r2, is_child_r2)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(3);
    };
    if is_child_r2 != 0 || pid_r2 == 0 {
        arena.rw_phase.store(3, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_RDLOCK,
            rw_addr,
            0x0300,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.rw_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.rw_order[slot].store(2, Ordering::Release);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0300,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    let _ = wait_child(pid_r1);
    let _ = wait_child(pid_w1);
    let _ = wait_child(pid_r2);

    if arena.rw_order[0].load(Ordering::Acquire) != 1
        || arena.rw_order[1].load(Ordering::Acquire) != 2
    {
        write_all(2, b"psynchctl: writer-preference or downgrade wakeup order failed\n");
        return Err(4);
    }
    Ok(())
}
