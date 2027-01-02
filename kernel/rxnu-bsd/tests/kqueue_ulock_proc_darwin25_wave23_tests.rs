//! Wave 23 Track 7 (Phase 139) integration tests:
//! Darwin 25 (`xnu-12377.121.6`) `bsd/sys/{event.h, ulock.h, proc.h}` complete
//! `EVFILT_*`/`KEVENT_FLAG_*`/`EV_*`/`NOTE_*`, `UL_*`/`ULF_*`, and `SIDL..SZOMB`/`P_*`
//! parity, plus live `KqueueInstance` `EVFILT_USER` and `ulock_turnstile` checks.

use rxnu_bsd::kqueue::{KeventQosWire, KqueueInstance};
use rxnu_bsd::kqueue_consts::*;
use rxnu_bsd::sched::ulock_consts::*;
use rxnu_bsd::sched::ulock_turnstile::{
    cleanup_turnstiles_for_pid, pop_turnstile_waiters_priority_ordered,
    register_turnstile_waiter, turnstile_waiter_count, ulock_shard_index_for_pid_uaddr,
};
use rxnu_mach::IpcSpace;

#[test]
fn darwin25_event_h_evfilt_and_kevent_flag_constants() {
    assert_eq!(EVFILT_READ, -1);
    assert_eq!(EVFILT_WRITE, -2);
    assert_eq!(EVFILT_AIO, -3);
    assert_eq!(EVFILT_VNODE, -4);
    assert_eq!(EVFILT_PROC, -5);
    assert_eq!(EVFILT_SIGNAL, -6);
    assert_eq!(EVFILT_TIMER, -7);
    assert_eq!(EVFILT_MACHPORT, -8);
    assert_eq!(EVFILT_FS, -9);
    assert_eq!(EVFILT_USER, -10);
    assert_eq!(EVFILT_VM, -12);
    assert_eq!(EVFILT_SOCK, -13);
    assert_eq!(EVFILT_MEMORYSTATUS, -14);
    assert_eq!(EVFILT_EXCEPT, -15);
    assert_eq!(EVFILT_NW_CHANNEL, -16);
    assert_eq!(EVFILT_WORKLOOP, -17);
    assert_eq!(EVFILT_EXCLAVES_NOTIFICATION, -18);
    assert_eq!(EVFILT_SYSCOUNT, 18);
    assert_eq!(EVFILT_THREADMARKER, EVFILT_SYSCOUNT);

    assert_eq!(KEVENT_FLAG_NONE, 0x0000_0000);
    assert_eq!(KEVENT_FLAG_IMMEDIATE, 0x0000_0001);
    assert_eq!(KEVENT_FLAG_ERROR_EVENTS, 0x0000_0002);
    assert_eq!(KEVENT_FLAG_STACK_EVENTS, 0x0000_0004);
    assert_eq!(KEVENT_FLAG_STACK_DATA, 0x0000_0008);
    assert_eq!(KEVENT_FLAG_WORKQ, 0x0000_0020);
    assert_eq!(KEVENT_FLAG_LEGACY32, 0x0000_0040);
    assert_eq!(KEVENT_FLAG_WORKQ_MANAGER, 0x0000_0200);
    assert_eq!(KEVENT_FLAG_WORKLOOP, 0x0000_0400);
    assert_eq!(KEVENT_FLAG_PARKING, 0x0000_0800);
    assert_eq!(KEVENT_FLAG_WORKLOOP_SERVICER_ATTACH, 0x0000_8000);
    assert_eq!(KEVENT_FLAG_WORKLOOP_SERVICER_DETACH, 0x0001_0000);
    assert_eq!(KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST, 0x0002_0000);
    assert_eq!(KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST, 0x0004_0000);
}

#[test]
fn darwin25_event_h_ev_action_and_output_flags() {
    assert_eq!(EV_ADD, 0x0001);
    assert_eq!(EV_DELETE, 0x0002);
    assert_eq!(EV_ENABLE, 0x0004);
    assert_eq!(EV_DISABLE, 0x0008);
    assert_eq!(EV_ONESHOT, 0x0010);
    assert_eq!(EV_CLEAR, 0x0020);
    assert_eq!(EV_RECEIPT, 0x0040);
    assert_eq!(EV_DISPATCH, 0x0080);
    assert_eq!(EV_UDATA_SPECIFIC, 0x0100);
    assert_eq!(EV_DISPATCH2, EV_DISPATCH | EV_UDATA_SPECIFIC);
    assert_eq!(EV_VANISHED, 0x0200);
    assert_eq!(EV_SYSFLAGS, 0xF000);
    assert_eq!(EV_FLAG0, 0x1000);
    assert_eq!(EV_FLAG1, 0x2000);
    assert_eq!(EV_POLL, EV_FLAG0);
    assert_eq!(EV_OOBAND, EV_FLAG1);
    assert_eq!(EV_ERROR, 0x4000);
    assert_eq!(EV_EOF, 0x8000);
    assert_eq!(EV_FLAG0 | EV_FLAG1 | EV_ERROR | EV_EOF, EV_SYSFLAGS);
}

#[test]
fn darwin25_event_h_per_filter_note_constants() {
    // EVFILT_VNODE
    assert_eq!(NOTE_DELETE, 0x0000_0001);
    assert_eq!(NOTE_WRITE, 0x0000_0002);
    assert_eq!(NOTE_EXTEND, 0x0000_0004);
    assert_eq!(NOTE_ATTRIB, 0x0000_0008);
    assert_eq!(NOTE_LINK, 0x0000_0010);
    assert_eq!(NOTE_RENAME, 0x0000_0020);
    assert_eq!(NOTE_REVOKE, 0x0000_0040);
    assert_eq!(NOTE_NONE, 0x0000_0080);
    assert_eq!(NOTE_FUNLOCK, 0x0000_0100);
    assert_eq!(NOTE_LEASE_DOWNGRADE, 0x0000_0200);
    assert_eq!(NOTE_LEASE_RELEASE, 0x0000_0400);

    // EVFILT_PROC
    assert_eq!(NOTE_EXIT, 0x8000_0000);
    assert_eq!(NOTE_FORK, 0x4000_0000);
    assert_eq!(NOTE_EXEC, 0x2000_0000);
    assert_eq!(NOTE_REAP, 0x1000_0000);
    assert_eq!(NOTE_SIGNAL, 0x0800_0000);
    assert_eq!(NOTE_EXITSTATUS, 0x0400_0000);
    assert_eq!(NOTE_EXIT_DETAIL, 0x0200_0000);
    assert_eq!(NOTE_EXIT_DECRYPTFAIL, 0x0001_0000);
    assert_eq!(NOTE_EXIT_MEMORY, 0x0002_0000);
    assert_eq!(NOTE_EXIT_CSERROR, 0x0004_0000);
    assert_eq!(NOTE_EXIT_DETAIL_MASK, 0x0007_0000);
    assert_eq!(NOTE_PDATAMASK, 0x000F_FFFF);
    assert_eq!(NOTE_PCTRLMASK, 0xFFF0_0000);
    assert_eq!(NOTE_PDATAMASK ^ NOTE_PCTRLMASK, u32::MAX);

    // EVFILT_TIMER
    assert_eq!(NOTE_SECONDS, 0x0000_0001);
    assert_eq!(NOTE_USECONDS, 0x0000_0002);
    assert_eq!(NOTE_NSECONDS, 0x0000_0004);
    assert_eq!(NOTE_ABSOLUTE, 0x0000_0008);
    assert_eq!(NOTE_LEEWAY, 0x0000_0010);
    assert_eq!(NOTE_CRITICAL, 0x0000_0020);
    assert_eq!(NOTE_BACKGROUND, 0x0000_0040);
    assert_eq!(NOTE_MACH_CONTINUOUS_TIME, 0x0000_0080);
    assert_eq!(NOTE_MACHTIME, 0x0000_0100);

    // EVFILT_USER
    assert_eq!(NOTE_FFNOP, 0x0000_0000);
    assert_eq!(NOTE_FFAND, 0x4000_0000);
    assert_eq!(NOTE_FFOR, 0x8000_0000);
    assert_eq!(NOTE_FFCOPY, 0xC000_0000);
    assert_eq!(NOTE_FFCTRLMASK, 0xC000_0000);
    assert_eq!(NOTE_FFLAGSMASK, 0x00FF_FFFF);
    assert_eq!(NOTE_TRIGGER, 0x0100_0000);
    assert_eq!(NOTE_FFCTRLMASK & NOTE_FFLAGSMASK, 0);
    assert_eq!(NOTE_FFCTRLMASK & NOTE_TRIGGER, 0);
}

#[test]
fn darwin25_ulock_h_complete_opcodes_flags_and_masks() {
    assert_eq!(UL_COMPARE_AND_WAIT, 1);
    assert_eq!(UL_UNFAIR_LOCK, 2);
    assert_eq!(UL_COMPARE_AND_WAIT_SHARED, 3);
    assert_eq!(UL_UNFAIR_LOCK64_SHARED, 4);
    assert_eq!(UL_COMPARE_AND_WAIT64, 5);
    assert_eq!(UL_COMPARE_AND_WAIT64_SHARED, 6);
    assert_eq!(UL_OSSPINLOCK, UL_COMPARE_AND_WAIT);
    assert_eq!(UL_HANDOFFLOCK, UL_UNFAIR_LOCK);
    assert_eq!(UL_DEBUG_SIMULATE_COPYIN_FAULT, 253);
    assert_eq!(UL_DEBUG_HASH_DUMP_ALL, 254);
    assert_eq!(UL_DEBUG_HASH_DUMP_PID, 255);

    assert_eq!(UL_OPCODE_MASK, 0x0000_00FF);
    assert_eq!(UL_FLAGS_MASK, 0xFFFF_FF00);
    assert_eq!(ULF_GENERIC_MASK, 0xFFFF_0000);
    assert_eq!(UL_OPCODE_MASK ^ UL_FLAGS_MASK, 0xFFFF_FFFF);

    assert_eq!(ULF_WAKE_ALL, 0x0000_0100);
    assert_eq!(ULF_WAKE_THREAD, 0x0000_0200);
    assert_eq!(ULF_WAKE_ALLOW_NON_OWNER, 0x0000_0400);
    assert_eq!(ULF_WAIT_WORKQ_DATA_CONTENTION, 0x0001_0000);
    assert_eq!(ULF_WAIT_CANCEL_POINT, 0x0002_0000);
    assert_eq!(ULF_WAIT_ADAPTIVE_SPIN, 0x0004_0000);
    assert_eq!(ULF_NO_ERRNO, 0x0100_0000);
    assert_eq!(ULF_DEADLINE, 0x0200_0000);

    assert_eq!(
        ULF_WAIT_MASK,
        ULF_NO_ERRNO
            | ULF_DEADLINE
            | ULF_WAIT_WORKQ_DATA_CONTENTION
            | ULF_WAIT_CANCEL_POINT
            | ULF_WAIT_ADAPTIVE_SPIN
    );
    assert_eq!(
        ULF_WAKE_MASK,
        ULF_NO_ERRNO | ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_WAKE_ALLOW_NON_OWNER
    );
}

#[test]
fn darwin25_proc_h_status_and_p_flags_parity() {
    assert_eq!(SIDL, 1);
    assert_eq!(SRUN, 2);
    assert_eq!(SSLEEP, 3);
    assert_eq!(SSTOP, 4);
    assert_eq!(SZOMB, 5);

    assert_eq!(P_ADVLOCK, 0x0000_0001);
    assert_eq!(P_CONTROLT, 0x0000_0002);
    assert_eq!(P_LP64, 0x0000_0004);
    assert_eq!(P_NOCLDSTOP, 0x0000_0008);
    assert_eq!(P_PPWAIT, 0x0000_0010);
    assert_eq!(P_PROFIL, 0x0000_0020);
    assert_eq!(P_SELECT, 0x0000_0040);
    assert_eq!(P_CONTINUED, 0x0000_0080);
    assert_eq!(P_SUGID, 0x0000_0100);
    assert_eq!(P_SYSTEM, 0x0000_0200);
    assert_eq!(P_TIMEOUT, 0x0000_0400);
    assert_eq!(P_TRACED, 0x0000_0800);
    assert_eq!(P_DISABLE_ASLR, 0x0000_1000);
    assert_eq!(P_WEXIT, 0x0000_2000);
    assert_eq!(P_EXEC, 0x0000_4000);
    assert_eq!(P_OWEUPC, 0x0000_8000);
    assert_eq!(P_AFFINITY, 0x0001_0000);
    assert_eq!(P_TRANSLATED, 0x0002_0000);
    assert_eq!(P_CLASSIC, P_TRANSLATED);
    assert_eq!(P_DELAYIDLESLEEP, 0x0004_0000);
    assert_eq!(P_CHECKOPENEVT, 0x0008_0000);
    assert_eq!(P_DEPENDENCY_CAPABLE, 0x0010_0000);
    assert_eq!(P_REBOOT, 0x0020_0000);
    assert_eq!(P_THCWD, 0x0100_0000);
    assert_eq!(P_ADOPTPERSONA, 0x0400_0000);
    assert_eq!(P_NOSHLIB, 0x1000_0000);
    assert_eq!(P_FORCEQUOTA, 0x2000_0000);
    assert_eq!(P_NOCLDWAIT, 0x4000_0000);
    assert_eq!(P_NOREMOTEHANG, 0x8000_0000);
    // Distinct memorystatus header bitspace (`kern_memorystatus.h:554`)
    assert_eq!(P_MEMSTAT_INTERNAL, 0x0000_1000);
}

#[test]
fn kqueue_evfilt_user_note_ff_trigger_and_clear_roundtrip() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);

    let add = [KeventQosWire {
        ident: 0x42,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_RECEIPT,
        qos: 0,
        udata: 0xCAFE,
        fflags: NOTE_FFCOPY | 0x00_000A,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }];
    let receipt = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &add, 4, false, None);
    assert_eq!(receipt.len(), 1);
    assert_eq!(receipt[0].flags, EV_ERROR);
    assert_eq!(receipt[0].data, 0);

    // Trigger with NOTE_TRIGGER | NOTE_FFOR
    let trig = [KeventQosWire {
        ident: 0x42,
        filter: EVFILT_USER,
        flags: 0,
        qos: 0,
        udata: 0xCAFE,
        fflags: NOTE_TRIGGER | NOTE_FFOR | 0x00_0050,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }];
    let ready = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &trig, 4, false, None);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].filter, EVFILT_USER);
    assert_eq!(ready[0].ident, 0x42);
    assert_eq!(ready[0].udata, 0xCAFE);
    assert_eq!(ready[0].fflags & NOTE_FFLAGSMASK, 0x00_005A);

    // Because EV_CLEAR was set, polling again produces no spurious event
    let empty = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &[], 4, false, None);
    assert!(empty.is_empty());

    // Delete cleanly
    let del = [KeventQosWire {
        ident: 0x42,
        filter: EVFILT_USER,
        flags: EV_DELETE | EV_RECEIPT,
        qos: 0,
        udata: 0xCAFE,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }];
    let del_r = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &del, 4, false, None);
    assert_eq!(del_r.len(), 1);
    assert_eq!(del_r[0].data, 0);
    assert_eq!(kq.knote_count(), 0);
}

#[test]
fn kqueue_evfilt_user_ev_dispatch2_udata_isolation() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);

    let regs = [
        KeventQosWire {
            ident: 0x99,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_DISPATCH2,
            qos: 0,
            udata: 0x1111,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
        KeventQosWire {
            ident: 0x99,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_DISPATCH2,
            qos: 0,
            udata: 0x2222,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let _ = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &regs, 4, false, None);
    assert_eq!(kq.knote_count(), 2);

    // Trigger only udata 0x2222
    let trig = [KeventQosWire {
        ident: 0x99,
        filter: EVFILT_USER,
        flags: EV_UDATA_SPECIFIC,
        qos: 0,
        udata: 0x2222,
        fflags: NOTE_TRIGGER | NOTE_FFCOPY | 0x00_0007,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    }];
    let out = kq.process_qos_with_lowat_and_vm(&ipc, None, None, None, None, &trig, 4, false, None);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].udata, 0x2222);
    assert_eq!(out[0].fflags & NOTE_FFLAGSMASK, 0x00_0007);
}

#[test]
fn ulock_shard_hash_and_turnstile_wait_wake_validation() {
    let pid = 23_007u32;
    let uaddr = 0x0000_0001_0040_2000u64;
    let local_key = ((pid as u64) << 48) | (uaddr & 0x0000_FFFF_FFFF_FFFF);

    let shard_a = ulock_shard_index_for_pid_uaddr(pid, uaddr);
    let shard_b = ulock_shard_index_for_pid_uaddr(pid, uaddr);
    assert_eq!(shard_a, shard_b);
    assert!(shard_a < 64);

    // Register two waiters, verify count, wake all with priority ordering
    register_turnstile_waiter(local_key, 7001, Some(7000));
    register_turnstile_waiter(local_key, 7002, Some(7000));
    assert_eq!(turnstile_waiter_count(local_key), 2);

    let woken = pop_turnstile_waiters_priority_ordered(local_key, true, None);
    assert_eq!(woken.len(), 2);
    assert!(woken.contains(&7001));
    assert!(woken.contains(&7002));
    assert_eq!(turnstile_waiter_count(local_key), 0);

    let _ = cleanup_turnstiles_for_pid(pid);
}
