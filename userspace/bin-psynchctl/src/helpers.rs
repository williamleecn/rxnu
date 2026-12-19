//! Turnstile Priority-Inheritance Mutex & Priority-Ordered CV Test Stages (`Stage 3` & `Stage 4`).

use crate::sys::*;
use core::sync::atomic::{AtomicU64, Ordering};

/// Stage 3: Contended `psynch_mutexwait` / `psynch_mutexdrop` Turnstile PI (`15 -> 63 -> 15`) & Priority Wake.
pub(crate) unsafe fn run_mutex_pi_stage(arena: &SharedPsynchArena) -> Result<(u32, u32), i32> {
    let mtx_addr = &arena.mtx_word as *const AtomicU64 as u64;

    let Ok((pid_mown, is_child_mown)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(5);
    };
    if is_child_mown != 0 || pid_mown == 0 {
        // `BSDTHREAD_CTL_SET_QOS`: arg1=target_port (0=self), arg2=qos_tier, arg3=rel_prio
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_BACKGROUND,
            0,
            0,
            0,
        );
        let my_tid = bsd_syscall6(SYS_THREAD_SELFID, 0, 0, 0, 0, 0, 0)
            .map(|(t, _)| t)
            .unwrap_or(0);
        arena.mtx_owner_tid.store(my_tid, Ordering::Release);
        arena.mtx_phase.store(1, Ordering::Release);

        let mut boosted_eff = get_packed_eff_prio();
        for _ in 0..400 {
            if arena.mtx_phase.load(Ordering::Acquire) >= 3 {
                let eff = get_packed_eff_prio();
                if eff >= 60 {
                    boosted_eff = eff;
                    break;
                }
            }
            sleep_us(2_000);
        }
        arena.mtx_boosted_eff.store(boosted_eff, Ordering::Release);

        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0100,
            my_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        arena
            .mtx_demoted_eff
            .store(get_packed_eff_prio(), Ordering::Release);
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.mtx_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }
    let owner_tid = arena.mtx_owner_tid.load(Ordering::Acquire);

    let Ok((pid_mlow, is_child_mlow)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(5);
    };
    if is_child_mlow != 0 || pid_mlow == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_UTILITY,
            0,
            0,
            0,
        );
        arena.mtx_phase.store(2, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXWAIT,
            mtx_addr,
            0x0200,
            0x0100,
            owner_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.mtx_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.mtx_order[slot].store(10, Ordering::Release);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0200,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.mtx_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_mhigh, is_child_mhigh)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(5);
    };
    if is_child_mhigh != 0 || pid_mhigh == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.mtx_phase.store(3, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXWAIT,
            mtx_addr,
            0x0300,
            0x0100,
            owner_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.mtx_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.mtx_order[slot].store(20, Ordering::Release);
        }
        sleep_us(4_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0200,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    let _ = wait_child(pid_mown);
    let _ = wait_child(pid_mhigh);
    let _ = wait_child(pid_mlow);

    let boosted = arena.mtx_boosted_eff.load(Ordering::Acquire);
    let demoted = arena.mtx_demoted_eff.load(Ordering::Acquire);
    if boosted != 63
        || demoted != 15
        || arena.mtx_order[0].load(Ordering::Acquire) != 20
        || arena.mtx_order[1].load(Ordering::Acquire) != 10
    {
        write_all(2, b"psynchctl: mutex Turnstile PI or priority wake order failed\n");
        return Err(6);
    }
    Ok((boosted, demoted))
}

/// Stage 4: `psynch_cvwait` / `psynch_cvsignal` / `psynch_cvbroad` Priority-Ordered Wakeup (`[63, 20]`).
pub(crate) unsafe fn run_cv_prio_stage(arena: &SharedPsynchArena) -> Result<(), i32> {
    let cv_addr = &arena.cv_word as *const AtomicU64 as u64;

    let Ok((pid_cvlow, is_child_cvlow)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(7);
    };
    if is_child_cvlow != 0 || pid_cvlow == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_UTILITY,
            0,
            0,
            0,
        );
        arena.cv_phase.store(1, Ordering::Release);
        let _ = bsd_syscall8(
            SYS_PSYNCH_CVWAIT,
            cv_addr,
            0x0100,
            0,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
            0,
        );
        let slot = arena.cv_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.cv_order[slot].store(10, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.cv_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_cvhigh, is_child_cvhigh)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return Err(7);
    };
    if is_child_cvhigh != 0 || pid_cvhigh == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.cv_phase.store(2, Ordering::Release);
        let _ = bsd_syscall8(
            SYS_PSYNCH_CVWAIT,
            cv_addr,
            0x0200,
            0,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
            0,
        );
        let slot = arena.cv_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.cv_order[slot].store(20, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.cv_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(15_000);

    let _ = bsd_syscall8(
        SYS_PSYNCH_CVSIGNAL,
        cv_addr,
        0x0200,
        0,
        0,
        0,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
    );
    let _ = wait_child(pid_cvhigh);
    sleep_us(5_000);

    let _ = bsd_syscall6(
        SYS_PSYNCH_CVBROAD,
        cv_addr,
        0x0200,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
        0,
    );
    let _ = wait_child(pid_cvlow);

    if arena.cv_order[0].load(Ordering::Acquire) != 20
        || arena.cv_order[1].load(Ordering::Acquire) != 10
    {
        write_all(2, b"psynchctl: cvsignal priority wakeup order failed\n");
        return Err(8);
    }
    Ok(())
}
