//! Stage M47 (`v8.2.0`) Integration Tests (`tests/` only):
//! - Hardware CPU-slot-aware 4-core run-queue selection & idle-CPU (`from_idx = usize::MAX`) Ring-0 claim
//! - Live `MIG 219 HOST_VM_INFO64` (`vm_stat`), `MIG 204 PROCESSOR_CPU_LOAD_INFO`, `MIG 407/419/420/4005/4006/4010`
//! - `MIG 3405 MACH_TASK_BASIC_INFO` (`20`) / `TASK_EVENTS_INFO` (`2`) & `MIG 3612 THREAD_BASIC_INFO` (`3`) / `THREAD_EXTENDED_INFO` (`5`)
//! - `sysctl` `hw.activecpu`, `vm.loadavg`, `vm.swapusage`, `kern.smp_per_cpu_dispatches`, `kern.smp_per_cpu_syscalls`, `kern.smp_per_cpu_ticks`

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::smp_preempt::SmpPreemptBalancer;
use rxnu_bsd::sched::{SchedProcState, ScheduledProcess};
use rxnu_bsd::syscall::consts::SYS_SYSCTL;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SavedRing3Context, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::PortName;
use rxnu_mig_iokit::{
    IokitMigServer, MIG_HOST_PROCESSORS, MIG_HOST_PROCESSOR_INFO, MIG_HOST_STATISTICS64,
    MIG_PROCESSOR_SET_TASKS, MIG_TASK_INFO, MIG_THREAD_INFO,
};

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

#[test]
fn test_m47_cpu_slot_idle_claim_and_4core_parallel_work_stealing() {
    let vfs = RamFs::new(false);
    let mut tasks = Vec::new();
    for (i, pid) in [200u32, 204, 208, 212].into_iter().enumerate() {
        let p = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
        tasks.push(ScheduledProcess {
            proc: p,
            tid: ((pid as u64) << 16) | 1,
            is_main_thread: true,
            ctx: SavedRing3Context::new_entry(0x1000_0000 + (i as u64) * 0x1000, 0x7FFF_0000, 0, 0x9000),
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        });
    }

    let mut bal = SmpPreemptBalancer::with_online_cpus(4);
    // Simulate all 4 physical cores (`CPU 0..3`) waking from Ring 0 idle (`from_idx = usize::MAX`) simultaneously!
    for cpu_slot in 0..4usize {
        let (picked_idx, picked_cpu, stole) = bal
            .select_next_ready_task_for_cpu(cpu_slot, &tasks, usize::MAX)
            .expect("each physical core 0..3 must claim one Ready task");
        assert_eq!(picked_cpu, cpu_slot);
        if cpu_slot == 0 {
            assert!(!stole);
        } else {
            assert!(stole);
        }
        tasks[picked_idx].state = SchedProcState::Running;
    }
    assert_eq!(bal.work_steals(), 3);
    assert_eq!(&bal.per_cpu_dispatches()[0..4], &[1, 1, 1, 1]);
}

#[test]
fn test_m47_live_host_vm_info64_processor_set_tasks_task_info_and_smp_sysctls() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(470, 0, Arc::clone(&vfs), false);
    mig.register_task(&proc.task);

    // Fault anonymous & CoW pages so live VM counters increment!
    let buf_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    proc.task.vm.lock().write_user_bytes(buf_va, &[0xAB; 64]).unwrap();

    // 1. `MIG 219` `HOST_VM_INFO64` (`flavor = 4`, `count = 40`)
    let reply_port = proc.task.ipc.lock().allocate_receive_port();
    let mut req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.host_self_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_HOST_STATISTICS64,
    }
    .encode(&mut req);
    req.extend_from_slice(&NDR_RECORD_X86_64);
    req.extend_from_slice(&4u32.to_le_bytes()); // HOST_VM_INFO64
    req.extend_from_slice(&40u32.to_le_bytes());
    finalize_mach_msg_size(&mut req);

    let rep = mig.handle_request_packet(&proc.task, &req);
    let rep_hdr = MachMsgHeaderWire::decode(&rep).unwrap();
    assert_eq!(rep_hdr.msgh_id, MIG_HOST_STATISTICS64 + 100);
    let ret_code = i32::from_le_bytes(rep[32..36].try_into().unwrap());
    let word_cnt = u32::from_le_bytes(rep[36..40].try_into().unwrap());
    assert_eq!(ret_code, 0);
    assert_eq!(word_cnt, 40);
    let free_count = u32::from_le_bytes(rep[40..44].try_into().unwrap());
    let active_count = u32::from_le_bytes(rep[44..48].try_into().unwrap());
    let spec_count = u32::from_le_bytes(rep[40 + 92..40 + 96].try_into().unwrap());
    assert!(free_count > spec_count && active_count > 0);

    // 2. `MIG 204` `PROCESSOR_CPU_LOAD_INFO` (`flavor = 2`), `MIG 407` `host_processors`, `MIG 4005` `processor_set_tasks`
    for (mid, payload) in [
        (MIG_HOST_PROCESSOR_INFO, Some(2u32)),
        (MIG_HOST_PROCESSORS, None),
        (MIG_PROCESSOR_SET_TASKS, None),
    ] {
        let mut p = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: proc.host_self_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: mid,
        }
        .encode(&mut p);
        if let Some(flv) = payload {
            p.extend_from_slice(&NDR_RECORD_X86_64);
            p.extend_from_slice(&flv.to_le_bytes());
        }
        finalize_mach_msg_size(&mut p);
        let r = mig.handle_request_packet(&proc.task, &p);
        let rh = MachMsgHeaderWire::decode(&r).unwrap();
        assert_eq!(rh.msgh_id, mid + 100);
        assert!(rh.is_complex());
    }

    // 3. `MIG 3405` `MACH_TASK_BASIC_INFO` (`flavor = 20`, 12 words) & `MIG 3612` `THREAD_BASIC_INFO` (`flavor = 3`, 10 words)
    for (port, mid, flv, cnt) in [
        (proc.task_self_port, MIG_TASK_INFO, 20u32, 12u32),
        (proc.thread_self_port, MIG_THREAD_INFO, 3u32, 10u32),
        (PortName(proc.thread_self_port.raw()), MIG_THREAD_INFO, 5u32, 28u32),
    ] {
        let mut p = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: mid,
        }
        .encode(&mut p);
        p.extend_from_slice(&NDR_RECORD_X86_64);
        p.extend_from_slice(&flv.to_le_bytes());
        p.extend_from_slice(&cnt.to_le_bytes());
        finalize_mach_msg_size(&mut p);
        let r = mig.handle_request_packet(&proc.task, &p);
        assert_eq!(i32::from_le_bytes(r[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(r[36..40].try_into().unwrap()), cnt);
    }

    // 4. `sysctl` `kern.smp_per_cpu_dispatches` (`[1, 124]`) & `vm.loadavg` (`[2, 2]`)
    let mut stats = SyscallStats::default();
    for mib in [[1i32, 124], [1, 125], [2, 2], [2, 5]] {
        let mut mib_bytes = [0u8; 8];
        mib_bytes[0..4].copy_from_slice(&mib[0].to_le_bytes());
        mib_bytes[4..8].copy_from_slice(&mib[1].to_le_bytes());
        proc.task.vm.lock().write_user_bytes(buf_va, &mib_bytes).unwrap();
        proc.task.vm.lock().write_user_bytes(buf_va + 64, &256u64.to_le_bytes()).unwrap();
        let act = router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, buf_va, 2, buf_va + 128, buf_va + 64, 0, 0),
            &mut stats,
        );
        assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    }
    // Verify `CTL_SYSCTL` `oidfmt` (`[0, 4, 1, 124..126]`) for Apple `/usr/sbin/sysctl`!
    for leaf in [124i32, 125, 126] {
        let mut oidfmt_mib = [0u8; 16];
        for (i, v) in [0i32, 4, 1, leaf].into_iter().enumerate() {
            oidfmt_mib[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        proc.task.vm.lock().write_user_bytes(buf_va, &oidfmt_mib).unwrap();
        proc.task.vm.lock().write_user_bytes(buf_va + 64, &64u64.to_le_bytes()).unwrap();
        let act = router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, buf_va, 4, buf_va + 128, buf_va + 64, 0, 0),
            &mut stats,
        );
        assert!(matches!(act, SyscallAction::ReturnToUser(0)));
        let fmt_out = proc.task.vm.lock().read_user_bytes(buf_va + 128, 6).unwrap();
        assert_eq!(&fmt_out[4..6], b"A\0");
    }
}
