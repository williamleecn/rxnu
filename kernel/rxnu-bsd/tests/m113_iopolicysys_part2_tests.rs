#![forbid(unsafe_code)]

//! Stage M113 (`v21.3.0`) & Wave 4 Track 3 — External Host Integration Tests for `#451 telemetry`,
//! `#477 proc_trace_log`, `sysctl.proc_cputype` / `sysctl.proc_native`, `/private/var/folders`
//! Base32 UID/GID Ownership, and End-to-End Syscall Dispatch (Part 2: `07..11`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopolicysys::{
    IoPolParamWire, IoPolicySysSubsystem, ProcTraceLogEntry, ThscCpiWire, IOPOL_CMD_GET,
    IOPOL_CMD_SET, IOPOL_DEFAULT, IOPOL_PARAM_WIRE_LEN, IOPOL_PASSIVE, IOPOL_SCOPE_PROCESS,
    IOPOL_SCOPE_THREAD, IOPOL_THROTTLE, IOPOL_TYPE_DISK, IOPOL_UTILITY,
    PROC_POLICY_ACTION_ENABLE, PROC_POLICY_ACTION_GET, PROC_POLICY_ACTION_SET,
    PROC_POLICY_BACKGROUND, PROC_POLICY_BOOST, PROC_POLICY_SCOPE_PROCESS,
    PROC_TRACE_RING_CAPACITY, SYS_IOPOLICYSYS, SYS_PROCESS_POLICY, SYS_PROC_TRACE_LOG,
    SYS_TELEMETRY, SYS_THREAD_SELFCOUNTS, TELEMETRY_CMD_MAX, TELEMETRY_CMD_MICROSTACKSHOT,
    TELEMETRY_CMD_PMI_SETUP, TELEMETRY_CMD_TIMER_EVENT, TELEMETRY_CMD_VOUCHER_NAME, THSC_CPI,
};
use rxnu_bsd::macos_cli_top_ps_consts::{
    MACH_TRAP_PID_FOR_TASK_NUM, MACH_TRAP_TASK_FOR_PID_NUM, MACH_TRAP_TASK_NAME_FOR_PID_NUM,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_LSTAT64, SYS_MKDIR, SYS_STAT64, SYS_SYSCTL,
    SYS_SYSCTLBYNAME,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_PID_FOR_TASK,
    MACH_TRAP_TASK_FOR_PID, MACH_TRAP_TASK_NAME_FOR_PID, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const NON_ROOT_EUID: u32 = 501;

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

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_errno(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, err.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}

#[test]
fn test_m113_07_telemetry_pmi_root_gate_and_proc_trace_log_32_slot_ring() {
    let sub = IoPolicySysSubsystem::new();

    assert_eq!(sub.record_telemetry_cmd_raw(NON_ROOT_EUID, TELEMETRY_CMD_PMI_SETUP, 1_000), Err(Errno::Eperm));
    assert_eq!(sub.record_telemetry_cmd_raw(0, TELEMETRY_CMD_PMI_SETUP, 1_000), Ok(()));
    assert_eq!(sub.record_telemetry_cmd_raw(NON_ROOT_EUID, TELEMETRY_CMD_TIMER_EVENT, 250), Ok(()));
    assert_eq!(sub.record_telemetry_cmd_raw(NON_ROOT_EUID, TELEMETRY_CMD_VOUCHER_NAME, 7), Ok(()));
    assert_eq!(sub.record_telemetry_cmd_raw(NON_ROOT_EUID, TELEMETRY_CMD_MICROSTACKSHOT, 1), Ok(()));
    assert_eq!(sub.record_telemetry_cmd_raw(0, TELEMETRY_CMD_MAX + 1, 0), Err(Errno::Einval));
    assert_eq!(sub.telemetry_calls_count(), 4);

    assert_eq!(sub.record_proc_trace_log_raw(11370, 0), Err(Errno::Einval));
    assert_eq!(sub.latest_proc_trace(), None);

    for i in 0..36u64 {
        sub.record_proc_trace_log_raw(11370 + (i as u32), 0x1_0000_0000 + i * 8).unwrap();
    }
    assert_eq!(sub.trace_logs_count(), 36);
    let ring = sub.proc_trace_entries();
    assert_eq!(ring.len(), PROC_TRACE_RING_CAPACITY);
    assert_eq!(ring[0], ProcTraceLogEntry { pid: 11374, trace_addr: 0x1_0000_0020 });
    assert_eq!(sub.latest_proc_trace(), Some(ProcTraceLogEntry { pid: 11405, trace_addr: 0x1_0000_0118 }));
}

#[test]
fn test_m113_08_on_process_exit_cleanup_and_format_summary() {
    let sub = IoPolicySysSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "iopol_calls=0 proc_policy_calls=0 throttled_scopes=0 selfcounts_calls=0 telemetry_calls=0 trace_logs=0"
    );

    let (pid_exit, pid_keep) = (11380u32, 11381u32);
    let thr_p = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    let pas_t = IoPolParamWire::new(IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK, IOPOL_PASSIVE);
    sub.iopolicysys_raw(pid_exit, 0, IOPOL_CMD_SET, thr_p).unwrap();
    sub.iopolicysys_raw(pid_exit, 101, IOPOL_CMD_SET, pas_t).unwrap();
    sub.iopolicysys_raw(pid_keep, 0, IOPOL_CMD_SET, thr_p).unwrap();
    assert_eq!(sub.throttled_scopes_count(), 3);

    sub.process_policy_raw(0, pid_exit, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_ENABLE, PROC_POLICY_BACKGROUND, 0, pid_exit).unwrap();
    sub.process_policy_raw(0, pid_keep, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_SET, PROC_POLICY_BOOST, 14, pid_keep).unwrap();
    sub.sample_thread_selfcounts_raw(THSC_CPI, 100_000, 4).unwrap();
    sub.record_telemetry_cmd_raw(0, TELEMETRY_CMD_PMI_SETUP, 0x2000).unwrap();
    sub.record_proc_trace_log_raw(pid_exit, 0x1_0000_4000).unwrap();

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.throttled_scopes_count(), 1);
    assert_eq!(
        sub.iopolicysys_raw(pid_exit, 0, IOPOL_CMD_GET, IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0)),
        Ok(IOPOL_DEFAULT)
    );
    assert_eq!(
        sub.process_policy_raw(0, pid_exit, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_GET, PROC_POLICY_BACKGROUND, 0, pid_exit),
        Ok(0)
    );
    assert_eq!(
        sub.process_policy_raw(0, pid_keep, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_GET, PROC_POLICY_BOOST, 0, pid_keep),
        Ok(14)
    );

    let expected = "iopol_calls=4 proc_policy_calls=4 throttled_scopes=1 selfcounts_calls=1 telemetry_calls=1 trace_logs=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m113_09_trapframe_syscalls_end_to_end() {
    let sub = IoPolicySysSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(11390, 0, Arc::clone(&vfs), false);
    let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x4D00_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    assert_eq!(sub.handle_sys_iopolicysys(&proc, &bsd_frame(SYS_IOPOLICYSYS, IOPOL_CMD_GET as u64, 0, 0, 0, 0, 0)), Err(Errno::Efault));

    let set_wire = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_UTILITY);
    proc.task.vm.lock().write_user_bytes(va, &set_wire.encode()).unwrap();
    assert_eq!(sub.handle_sys_iopolicysys(&proc, &bsd_frame(SYS_IOPOLICYSYS, 0, va, 0, 0, 0, 0)), Err(Errno::Einval));
    assert_eq!(sub.handle_sys_iopolicysys(&proc, &bsd_frame(SYS_IOPOLICYSYS, 2, va, 0, 0, 0, 0)), Ok(0));

    let get_wire = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    proc.task.vm.lock().write_user_bytes(va, &get_wire.encode()).unwrap();
    assert_eq!(sub.handle_sys_iopolicysys(&proc, &bsd_frame(SYS_IOPOLICYSYS, 1, va, 0, 0, 0, 0)), Ok(0));
    let out_raw = proc.task.vm.lock().read_user_bytes(va, IOPOL_PARAM_WIRE_LEN).unwrap();
    assert_eq!(IoPolParamWire::decode(&out_raw).unwrap().iop_policy, IOPOL_UTILITY);

    let f_set = bsd_frame(SYS_PROCESS_POLICY, PROC_POLICY_SCOPE_PROCESS as u64, PROC_POLICY_ACTION_SET as u64, PROC_POLICY_BACKGROUND as u64, 7, 0, 0);
    let f_get = bsd_frame(SYS_PROCESS_POLICY, PROC_POLICY_SCOPE_PROCESS as u64, PROC_POLICY_ACTION_GET as u64, PROC_POLICY_BACKGROUND as u64, 0, va + 0x40, 0);
    assert_eq!(sub.handle_sys_process_policy(&proc, &f_set), Ok(0));
    assert_eq!(sub.handle_sys_process_policy(&proc, &f_get), Ok(7));

    assert_eq!(sub.handle_sys_thread_selfcounts(&proc, &bsd_frame(SYS_THREAD_SELFCOUNTS, THSC_CPI as u64, va + 0x80, 16, 0, 0, 0)), Ok(0));
    let cpi = ThscCpiWire::decode(&proc.task.vm.lock().read_user_bytes(va + 0x80, 16).unwrap()).unwrap();
    assert!(cpi.instructions > 0 && cpi.cycles > 0);

    assert_eq!(sub.handle_sys_telemetry(&proc, &bsd_frame(SYS_TELEMETRY, TELEMETRY_CMD_PMI_SETUP as u64, 99, 0, 0, 0, 0)), Ok(0));
    assert_eq!(sub.handle_sys_proc_trace_log(&proc, &bsd_frame(SYS_PROC_TRACE_LOG, 0, 0x1000_8800, 0, 0, 0, 0)), Ok(0));
}

#[test]
fn test_m113_10_wave4_track3_proc_cputype_proc_native_and_mach_trap_nums() {
    assert_eq!(
        (MACH_TRAP_TASK_NAME_FOR_PID_NUM, MACH_TRAP_TASK_FOR_PID_NUM, MACH_TRAP_PID_FOR_TASK_NUM),
        (44, 45, 46)
    );
    assert_eq!(
        (MACH_TRAP_TASK_NAME_FOR_PID_NUM, MACH_TRAP_TASK_FOR_PID_NUM, MACH_TRAP_PID_FOR_TASK_NUM),
        (MACH_TRAP_TASK_NAME_FOR_PID, MACH_TRAP_TASK_FOR_PID, MACH_TRAP_PID_FOR_TASK)
    );

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(11395, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D10_0000, false, true, 0x2000, 0, VmProt::RW)
        .unwrap();

    let ctl_va = va;
    let oid_out_va = va + 0x40;
    let len_va = va + 0x80;
    let name_va = va + 0x100;
    let val_va = va + 0x200;

    proc.task.vm.lock().write_user_bytes(ctl_va, &[0, 0, 0, 0, 3, 0, 0, 0]).unwrap();
    proc.task.vm.lock().write_user_bytes(name_va, b"sysctl.proc_cputype\0").unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &16u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, ctl_va, 2, oid_out_va, len_va, name_va, 19),
            &mut stats,
        )),
        0
    );
    let oid_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(oid_len, 8);
    let oid_raw = proc.task.vm.lock().read_user_bytes(oid_out_va, 8).unwrap();
    assert_eq!(i32::from_le_bytes(oid_raw[0..4].try_into().unwrap()), 1);
    assert_eq!(i32::from_le_bytes(oid_raw[4..8].try_into().unwrap()), 295);

    for pid_arg in [11395i32, 0i32] {
        proc.task.vm.lock().write_user_bytes(oid_out_va + 8, &pid_arg.to_le_bytes()).unwrap();
        proc.task.vm.lock().write_user_bytes(len_va, &4u64.to_le_bytes()).unwrap();
        assert_eq!(
            expect_ok(router.dispatch(
                &proc,
                &bsd_frame(SYS_SYSCTL, oid_out_va, 3, val_va, len_va, 0, 0),
                &mut stats,
            )),
            0
        );
        let cputype = u32::from_le_bytes(
            proc.task.vm.lock().read_user_bytes(val_va, 4).unwrap().try_into().unwrap(),
        );
        assert_eq!(cputype, 0x0100_0007);
    }

    proc.task.vm.lock().write_user_bytes(oid_out_va + 8, &(-1i32).to_le_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &4u64.to_le_bytes()).unwrap();
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, oid_out_va, 3, val_va, len_va, 0, 0),
            &mut stats,
        ),
        Errno::Esrch,
    );
    proc.task.vm.lock().write_user_bytes(len_va, &4u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, oid_out_va, 2, val_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(val_va, 4).unwrap().try_into().unwrap()),
        0x0100_0007
    );

    proc.task.vm.lock().write_user_bytes(name_va, b"sysctl.proc_native\0").unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &16u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, ctl_va, 2, oid_out_va, len_va, name_va, 18),
            &mut stats,
        )),
        0
    );
    let nat_oid = proc.task.vm.lock().read_user_bytes(oid_out_va, 8).unwrap();
    assert_eq!(
        (
            i32::from_le_bytes(nat_oid[0..4].try_into().unwrap()),
            i32::from_le_bytes(nat_oid[4..8].try_into().unwrap()),
        ),
        (1, 296)
    );
    proc.task.vm.lock().write_user_bytes(len_va, &4u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTLBYNAME, name_va, 18, val_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(val_va, 4).unwrap().try_into().unwrap()),
        1
    );

    let iop_va = va + 0x300;
    proc.task
        .vm
        .lock()
        .write_user_bytes(iop_va, &IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE).encode())
        .unwrap();
    expect_errno(
        router.dispatch(&proc, &bsd_frame(SYS_IOPOLICYSYS, 0, iop_va, 0, 0, 0, 0), &mut stats),
        Errno::Einval,
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_IOPOLICYSYS, 2, iop_va, 0, 0, 0, 0), &mut stats)),
        0
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(iop_va, &IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0).encode())
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_IOPOLICYSYS, 1, iop_va, 0, 0, 0, 0), &mut stats)),
        0
    );
    let got_pol = IoPolParamWire::decode(&proc.task.vm.lock().read_user_bytes(iop_va, 16).unwrap())
        .unwrap()
        .iop_policy;
    assert_eq!(got_pol, IOPOL_THROTTLE);
}

#[test]
fn test_m113_11_windowserver_var_folders_base32_owner_uid_stat64_and_lstat64() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(11398, 88, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D20_0000, false, true, 0x2000, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let st_va = va + 0x200;
    let write_cstr = |s: &str| {
        let mut b = Vec::with_capacity(s.len() + 1);
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        proc.task.vm.lock().write_user_bytes(path_va, &b).unwrap();
    };

    for dir in [
        "/private",
        "/private/var",
        "/private/var/folders",
        "/private/var/folders/zz",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r/T",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000m00000gn",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000m00000gn/T",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000084000021",
        "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000084000021/C",
        "/var",
        "/var/folders",
        "/var/folders/zz",
        "/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r",
        "/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r/T",
    ] {
        write_cstr(dir);
        let _ = router.dispatch(&proc, &bsd_frame(SYS_MKDIR, path_va, 0o700, 0, 0, 0, 0), &mut stats);
    }

    for (path, expected_uid) in [
        ("/private/var/folders/zz", 0u32),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r", 88u32),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r/T", 88u32),
        ("/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r/T", 88u32),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T", 0u32),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n00000m00000gn/T", 501u32),
        ("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000084000021/C", 65u32),
    ] {
        for sys_num in [SYS_LSTAT64, SYS_STAT64] {
            write_cstr(path);
            proc.task.vm.lock().write_user_bytes(st_va, &[0u8; 144]).unwrap();
            assert_eq!(
                expect_ok(router.dispatch(&proc, &bsd_frame(sys_num, path_va, st_va, 0, 0, 0, 0), &mut stats)),
                0,
                "stat syscall {} failed for {}",
                sys_num,
                path
            );
            let st = proc.task.vm.lock().read_user_bytes(st_va, 144).unwrap();
            let st_uid = u32::from_le_bytes(st[16..20].try_into().unwrap());
            let st_gid = u32::from_le_bytes(st[20..24].try_into().unwrap());
            assert_eq!((st_uid, st_gid), (expected_uid, expected_uid), "mismatch for {}", path);
        }
    }
}
