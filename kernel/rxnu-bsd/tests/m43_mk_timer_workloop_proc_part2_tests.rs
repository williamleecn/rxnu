#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`) Integration Tests — `kqueue_workloop_ctl`, `EVFILT_PROC` `NOTE_EXIT`
//! (`EV_ONESHOT`), and `WQ_FLAG_THREAD_EVENT_MANAGER` Upcall Parity (Part 2: `03..04`).

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_m43_kqueue_workloop_ctl_receives_evfilt_proc_and_signal() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, EVFILT_PROC, EVFILT_SIGNAL, EV_ADD, EV_ENABLE, NOTE_EXIT,
    };

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    launchd.pthread_reg.lock().wqthread = 0x1000_2000;
    launchd.signals.lock().set_action(15, rxnu_bsd::signal::SigActionEntry { handler_rip: rxnu_bsd::signal::SIG_IGN, ..Default::default() }).unwrap();
    let agent = BsdProcess::spawn_new(55, 0, Arc::clone(&vfs), false);

    let va = launchd
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Create workloop `wl_id = 0x7777` via `#530 SYS_KQUEUE_WORKLOOP_CTL` (`KQ_WORKLOOP_CREATE = 1`)
    let mut params = [0u8; 40];
    params[0..4].copy_from_slice(&40i32.to_le_bytes());
    params[8..16].copy_from_slice(&0x7777u64.to_le_bytes());
    launchd.task.vm.lock().write_user_bytes(va, &params).unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(530, 1, 0, va, 40, 0, 0),
            &mut stats,
        )),
        0
    );

    // 2. Register `EVFILT_PROC` (`NOTE_EXIT`) for PID 55 and `EVFILT_SIGNAL` (`SIGTERM = 15`) via `#375 SYS_KEVENT_ID`
    let ch_proc = KeventQosWire {
        ident: 55,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0xAA,
        fflags: NOTE_EXIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let ch_sig = KeventQosWire {
        ident: 15,
        filter: EVFILT_SIGNAL,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0xBB,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let mut ch_buf = Vec::with_capacity(KeventQosWire::SIZE * 2);
    ch_proc.encode(&mut ch_buf);
    ch_sig.encode(&mut ch_buf);
    launchd
        .task
        .vm
        .lock()
        .write_user_bytes(va + 128, &ch_buf)
        .unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(375, 0x7777, va + 128, 2, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 3. Fire child exit for PID 55 and `SIGTERM` to PID 1, then verify both events arrive on `wl_id = 0x7777`!
    let _ = &agent;
    vfs.record_child_exit_for_proc(55, 1, 55, 0, 9);
    vfs.signal_pid(1, 15).unwrap();

    let n_ev = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(375, 0x7777, 0, 0, va + 512, 4, 0),
        &mut stats,
    ));
    assert_eq!(n_ev, 2, "KQ_WORKLOOP_CREATE workloop must receive both EVFILT_PROC and EVFILT_SIGNAL");
}

#[test]
fn test_m43_evfilt_proc_note_exit_sets_ev_oneshot_and_event_manager_upcall_flag() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_PROC, EVFILT_USER, EV_ADD, EV_CLEAR, EV_DELETE,
        EV_DISPATCH, EV_ENABLE, EV_ONESHOT, EV_RECEIPT, NOTE_EXIT, NOTE_TRIGGER,
    };
    use rxnu_bsd::psynch_consts::WQ_FLAG_THREAD_EVENT_MANAGER;
    use rxnu_bsd::sched::{smp_preempt, SchedProcState, ScheduledProcess, SchedulerInner};
    use rxnu_hal::arch::SavedRing3Context;
    use rxnu_mach::IpcSpace;

    // 1. Verify `KEVENT_FLAG_ERROR_EVENTS` (`error_events_only = true`) suppresses `data == 0` `EV_RECEIPT` on ADD & DELETE.
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let mux_add = KeventQosWire {
        ident: 40,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH | 0x0100 | EV_RECEIPT,
        qos: 0,
        udata: 0x1001,
        fflags: NOTE_EXIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err_out = kq.process_qos_full(&ipc, None, None, &[mux_add], 4, true);
    assert!(
        err_out.is_empty(),
        "KEVENT_FLAG_ERROR_EVENTS must suppress 0-error EV_RECEIPT events on EV_ADD"
    );

    // 2. Verify `EVFILT_PROC` `NOTE_EXIT` sets `EV_ONESHOT` (`0x0010`) in returned `flags` and deletes the knote.
    kq.notify_proc_exit(40, 0);
    let evs = kq.process_qos_full(&ipc, None, None, &[], 4, false);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].ident, 40);
    assert_eq!(evs[0].filter, EVFILT_PROC);
    assert_ne!(
        evs[0].flags & EV_ONESHOT,
        0,
        "EVFILT_PROC NOTE_EXIT must set EV_ONESHOT so libdispatch marks muxed unote deleted"
    );
    assert!(kq.is_empty(), "EVFILT_PROC knote must auto-delete after NOTE_EXIT");

    let mux_del = KeventQosWire {
        flags: EV_DELETE | EV_RECEIPT,
        ..mux_add
    };
    let err_del = kq.process_qos_full(&ipc, None, None, &[mux_del], 4, true);
    assert!(
        err_del.is_empty(),
        "KEVENT_FLAG_ERROR_EVENTS must suppress 0-error EV_RECEIPT events on EV_DELETE"
    );

    // 3. Verify `WorkqOwner::WorkqKevent` (`workq_kqueue`) arms `wqthread` with `WQ_FLAG_THREAD_EVENT_MANAGER` (`1 << 20`)
    //    so `__pthread_wqthread` sets `_PTHREAD_PRIORITY_EVENT_MANAGER_FLAG` (`1 << 25`) and drains `__dispatch_mgr_q`!
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(1, 0, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    proc.pthread_reg.lock().wqthread = 0x1000_2b39;
    let _ = proc.psynch.workq_open();
    let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
    let mgr_poke = KeventQosWire {
        ident: 1,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        qos: 0x0200_0000,
        udata: (-8i64) as u64,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = wq_kq.process_qos_full(&proc.task.ipc.lock(), None, None, &[mgr_poke], 0, false);

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut sched = SchedulerInner {
        router,
        tasks: vec![ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: 1,
            is_main_thread: true,
            ctx: SavedRing3Context::new_entry(0x1000_0000, 0x7000_0000, 0, proc.cr3_phys()),
            state: SchedProcState::Running,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        }],
        current_idx: 0,
            tid_to_idx: std::collections::BTreeMap::new(),
        context_switches: 0,
        workq_pool: std::collections::BTreeMap::new(),
        workq_pending_plain: std::collections::BTreeMap::new(),
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited: false,
        smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
    };
    let non_mgr_ev = KeventQosWire {
        ident: 2,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        qos: 0x0000_1500,
        udata: 0x1234,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = wq_kq.process_qos_full(&proc.task.ipc.lock(), None, None, &[non_mgr_ev], 0, false);

    let woken = sched.pump_process_workqueues(&proc);
    assert_eq!(woken, 2, "EventManager and regular WorkqKevent buckets must dispatch independently");
    assert_eq!(sched.tasks.len(), 3);
    assert_ne!(
        sched.tasks[1].ctx.r8 & WQ_FLAG_THREAD_EVENT_MANAGER,
        0,
        "EventManager bucket (qos & 0x0200_0000 != 0) MUST set WQ_FLAG_THREAD_EVENT_MANAGER"
    );
    assert_eq!(
        sched.tasks[2].ctx.r8 & WQ_FLAG_THREAD_EVENT_MANAGER,
        0,
        "Regular WorkqKevent bucket (qos & 0x0200_0000 == 0) MUST NOT set WQ_FLAG_THREAD_EVENT_MANAGER"
    );
}
