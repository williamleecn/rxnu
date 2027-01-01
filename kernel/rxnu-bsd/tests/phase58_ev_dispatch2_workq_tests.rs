use std::sync::Arc;

use rxnu_hal::executor::KernelExecutor;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_TIMER, EVFILT_USER, EV_ADD, EV_CLEAR, EV_DELETE,
    EV_DISPATCH, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, NOTE_ABSOLUTE, NOTE_MACHTIME,
    NOTE_TRIGGER,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{smp_preempt, SchedProcState, ScheduledProcess, SchedulerInner};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SavedRing3Context;
use rxnu_mach::IpcSpace;
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn test_phase58_ev_dispatch2_inflight_oneshot_einprogress_and_serial_workq_kevent() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let udata_du = 0x6000_00d3_4fa0u64;
    let add = KeventQosWire {
        ident: 0x77,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata: udata_du,
        fflags: NOTE_ABSOLUTE | NOTE_MACHTIME,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[add], 4, true).is_empty());

    let ready = kq.process_qos_full(&ipc, None, None, &[], 4, false);
    assert_eq!(ready.len(), 1);
    assert_ne!(ready[0].flags & EV_ONESHOT, 0);
    kq.record_in_flight_oneshots_for_tid(0x32b_0002, &ready);

    let del = KeventQosWire {
        ident: 0x77,
        filter: EVFILT_TIMER,
        flags: EV_DELETE | EV_UDATA_SPECIFIC,
        qos: 0,
        udata: udata_du,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err_evs = kq.process_qos_full(&ipc, None, None, &[del], 4, true);
    assert_eq!(err_evs.len(), 1);
    assert_ne!(err_evs[0].flags & EV_ERROR, 0);
    assert_eq!(err_evs[0].data, Errno::Einprogress.code() as i64);

    kq.clear_in_flight_oneshots_for_tid(0x32b_0002);
    assert!(kq.process_qos_full(&ipc, None, None, &[del], 4, true).is_empty());

    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(99, 0, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    proc.pthread_reg.lock().wqthread = 0x1000_4000;
    let _ = proc.psynch.workq_open();
    let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
    for id in [10u64, 11u64] {
        let ev = KeventQosWire {
            ident: id,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_CLEAR,
            qos: 0x1500,
            udata: 0x9000 + id,
            fflags: NOTE_TRIGGER,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        };
        let _ = wq_kq.process_qos_full(&proc.task.ipc.lock(), None, None, &[ev], 0, false);
    }
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let mut sched = SchedulerInner {
        router: XnuSyscallRouter::new(mig),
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
    assert_eq!(sched.pump_process_workqueues(&proc), 1);
    assert_eq!(sched.pump_process_workqueues(&proc), 0);
}
