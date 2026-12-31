//! Stage M67 (`v12.2.0`) — Host Unit & Integration Tests for Darwin `work_interval_ctl` (`#499`)
//! Realtime Audio/Render Frame Deadline Telemetry & `kqueue_workloop_ctl` (`#530`) Bound QoS Workloops.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::MAXPRI_USER;
use rxnu_bsd::sched::ulock_turnstile::thread_effective_priority;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_KQUEUE_WORKLOOP_CTL, SYS_SYSCTL, SYS_WORK_INTERVAL_CTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::work_interval_consts::*;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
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
fn test_m67_work_interval_create2_join_coreaudio_qos_boost_deadline_notify_and_kqueue_workloop_ctl() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(6701, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();
    let tid = proc.main_tid();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3100_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. `CREATE2` (`op = 4`) joinable `COREAUDIO` work interval -> returns `(wi_id != 0, wi_port != 0)`!
    let cflags = WORK_INTERVAL_FLAG_JOINABLE
        | WORK_INTERVAL_FLAG_GROUP
        | WORK_INTERVAL_FLAG_UNRESTRICTED
        | WORK_INTERVAL_TYPE_COREAUDIO;
    let mut create_params = [0u8; 16];
    create_params[12..16].copy_from_slice(&cflags.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &create_params).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, va, 16, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out_cp = proc.task.vm.lock().read_user_bytes(va, 16).unwrap();
    let wi_id = u64::from_le_bytes(out_cp[0..8].try_into().unwrap());
    let wi_port = u32::from_le_bytes(out_cp[8..12].try_into().unwrap());
    assert!(wi_id >= 0x100 && wi_port != 0);

    // 2. `GET_FLAGS` (`op = 9`) via `wi_port` returns exact `cflags`!
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_WORK_INTERVAL_CTL,
                WORK_INTERVAL_OPERATION_GET_FLAGS as u64,
                wi_port as u64,
                va + 32,
                4,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_flags = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(va + 32, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(got_flags, cflags);

    // 3. `JOIN` (`op = 5`) via `wi_port` elevates thread priority to `MAXPRI_USER (63)` (`COREAUDIO`)!
    proc.task.vm.lock().write_user_bytes(va + 48, &wi_port.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_JOIN as u64, 0, va + 48, 4, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(thread_effective_priority(tid), MAXPRI_USER);

    // 4. `NOTIFY` (`op = 3`) 1 on-time frame (`finish <= deadline`) + 1 missed-deadline frame (`finish > deadline`)!
    let mut notif_ok = [0u8; 40];
    notif_ok[0..8].copy_from_slice(&1_000_000u64.to_le_bytes());
    notif_ok[8..16].copy_from_slice(&2_500_000u64.to_le_bytes());
    notif_ok[16..24].copy_from_slice(&3_000_000u64.to_le_bytes());
    notif_ok[24..32].copy_from_slice(&3_000_000u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 64, &notif_ok).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_NOTIFY as u64, wi_id, va + 64, 40, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let mut notif_miss = [0u8; 40];
    notif_miss[0..8].copy_from_slice(&3_000_000u64.to_le_bytes());
    notif_miss[8..16].copy_from_slice(&6_200_000u64.to_le_bytes());
    notif_miss[16..24].copy_from_slice(&6_000_000u64.to_le_bytes());
    notif_miss[24..32].copy_from_slice(&6_000_000u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 128, &notif_miss).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_NOTIFY as u64, wi_id, va + 128, 40, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // Leave (`JOIN` with `port = 0`) clears realtime QoS override!
    proc.task.vm.lock().write_user_bytes(va + 48, &0u32.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_JOIN as u64, 0, va + 48, 4, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(thread_effective_priority(tid) < MAXPRI_USER);

    // 5. `#530 kqueue_workloop_ctl`: `KQ_WORKLOOP_CREATE` (`36`B packed `kqueue_workloop_params`) with bound thread + `wi_port`!
    let mut wl_params = [0u8; 36];
    wl_params[0..4].copy_from_slice(&36i32.to_le_bytes());
    let wl_flags = KQ_WORKLOOP_CREATE_SCHED_PRI
        | KQ_WORKLOOP_CREATE_WORK_INTERVAL
        | KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD;
    wl_params[4..8].copy_from_slice(&wl_flags.to_le_bytes());
    wl_params[8..16].copy_from_slice(&0xABCD_6701u64.to_le_bytes());
    wl_params[16..20].copy_from_slice(&54i32.to_le_bytes());
    wl_params[32..36].copy_from_slice(&wi_port.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 256, &wl_params).unwrap();

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_KQUEUE_WORKLOOP_CTL, KQ_WORKLOOP_CREATE, 0, va + 256, 36, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(proc.workloop_kqueues.lock().contains_key(&0xABCD_6701));
    assert_eq!(thread_effective_priority(tid), MAXPRI_USER);

    // Destroy workloop & work interval
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_KQUEUE_WORKLOOP_CTL, KQ_WORKLOOP_DESTROY, 0xABCD_6701, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_DESTROY as u64, wi_id, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 6. Query `sysctl kern.work_interval_summary` (`[1, 148]`)!
    let mib_va = va + 512;
    let out_va = va + 544;
    let len_va = va + 960;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), 148i32.to_le_bytes()].concat())
            .unwrap();
        vm.write_user_bytes(len_va, &256u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, out_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let summary = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert!(
        summary.contains("on_time=1 deadline_misses=1") && summary.contains("wl_creates=1 wl_destroys=1"),
        "summary={}",
        summary
    );
}

#[test]
fn test_m67_work_interval_instance_start_update_finish() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(6702, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // Create joinable CA_CLIENT interval (flags = 0x3000_0001, matching AppKit VBL monitor).
    let mut create_params = [0u8; 16];
    create_params[12..16].copy_from_slice(&0x3000_0001u32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &create_params).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, va, 16, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out_cp = proc.task.vm.lock().read_user_bytes(va, 16).unwrap();
    let wi_id = u64::from_le_bytes(out_cp[0..8].try_into().unwrap());

    // Prepare 96-byte work_interval_instance_data at va + 128.
    let inst_va = va + 128;
    let mut inst = [0u8; WORK_INTERVAL_INSTANCE_DATA_SIZE];
    inst[0..8].copy_from_slice(&wi_id.to_le_bytes());
    inst[16..24].copy_from_slice(&1_000_000u64.to_le_bytes());
    inst[24..32].copy_from_slice(&1_500_000u64.to_le_bytes());
    inst[32..40].copy_from_slice(&2_000_000u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(inst_va, &inst).unwrap();

    // START (op=6) writes a non-zero instance_id at offset +8.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_WORK_INTERVAL_CTL,
                WORK_INTERVAL_OPERATION_START as u64,
                wi_id,
                inst_va,
                WORK_INTERVAL_INSTANCE_DATA_SIZE as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let id_after_start = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(inst_va + 8, 8).unwrap().try_into().unwrap(),
    );
    assert!(id_after_start != 0);

    // UPDATE (op=7) succeeds cleanly.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_WORK_INTERVAL_CTL,
                WORK_INTERVAL_OPERATION_UPDATE as u64,
                wi_id,
                inst_va,
                WORK_INTERVAL_INSTANCE_DATA_SIZE as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // FINISH (op=8) succeeds and clears instance_id at offset +8.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_WORK_INTERVAL_CTL,
                WORK_INTERVAL_OPERATION_FINISH as u64,
                wi_id,
                inst_va,
                WORK_INTERVAL_INSTANCE_DATA_SIZE as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let id_after_finish = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(inst_va + 8, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(id_after_finish, 0);
}
