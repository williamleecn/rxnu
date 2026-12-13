//! Stage M101 (`v19.1.0`) — Host Integration Tests for Darwin System V Semaphore Sets
//! (`#254 semctl`, `#255 semget`, `#256 semop`, `#251 semsys`), Atomic Multi-`sembuf`
//! Rollback, Per-Process `SEM_UNDO` Exit Recovery, 88-Byte LP64 `user64_semid_ds`, & Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sysv_sem::{SemOpDesc, SysvSemSubsystem};
use rxnu_bsd::sysv_sem_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const OWNER_UID: u32 = 501;
const OWNER_GID: u32 = 20;
const OTHER_UID: u32 = 502;
const TEST_EPOCH_SEC: u64 = 1_735_690_000;

const fn sop(sem_num: u16, sem_op: i16, sem_flg: i16) -> SemOpDesc {
    SemOpDesc { sem_num, sem_op, sem_flg }
}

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
fn test_m101_semget_ipc_private_excl_duplicate_and_nsems_validation() {
    assert_eq!((SYS_SEMSYS, SYS_SEMCTL, SYS_SEMGET, SYS_SEMOP), (251, 254, 255, 256));
    let subsys = SysvSemSubsystem::new();

    let priv_a = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 3, IPC_CREAT | 0o600).unwrap();
    let priv_b = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 2, IPC_CREAT | 0o600).unwrap();
    assert!(priv_a >= SYSV_SEMID_BASE && priv_b > priv_a);
    assert_eq!((subsys.active_sets_count(), subsys.active_sems_count()), (2, 5));

    let key = 0x5101;
    assert_eq!(subsys.semget_raw(OWNER_UID, OWNER_GID, key, 4, 0o660), Err(Errno::Enoent));
    let named_id = subsys
        .semget_raw(OWNER_UID, OWNER_GID, key, 4, IPC_CREAT | IPC_EXCL | 0o660)
        .unwrap();
    assert_eq!(subsys.semget_raw(OWNER_UID, OWNER_GID, key, 4, IPC_CREAT | 0o660), Ok(named_id));
    assert_eq!(
        subsys.semget_raw(OWNER_UID, OWNER_GID, key, 4, IPC_CREAT | IPC_EXCL | 0o660),
        Err(Errno::Eexist)
    );
    assert_eq!(
        subsys.semget_raw(OWNER_UID, OWNER_GID, key, 5, IPC_CREAT | 0o660),
        Err(Errno::Einval)
    );

    for bad_nsems in [0, -1, (SEMMSL + 1) as i32] {
        assert_eq!(
            subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, bad_nsems, IPC_CREAT | 0o600),
            Err(Errno::Einval)
        );
    }
}

#[test]
fn test_m101_semctl_setval_getval_getall_setall_and_semvmx_erange() {
    let subsys = SysvSemSubsystem::new();
    let semid = subsys.semget_raw(OWNER_UID, OWNER_GID, 0x5102, 3, IPC_CREAT | 0o660).unwrap();

    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![0, 0, 0]));
    subsys.semctl_setval(OWNER_UID, OWNER_GID, semid, 1, 42, TEST_EPOCH_SEC).unwrap();
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 1), Ok(42));
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 3), Err(Errno::Einval));

    subsys
        .semctl_setval(OWNER_UID, OWNER_GID, semid, 0, SEMVMX as i32, TEST_EPOCH_SEC + 1)
        .unwrap();
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 0), Ok(SEMVMX));
    assert_eq!(
        subsys.semctl_setval(OWNER_UID, OWNER_GID, semid, 0, (SEMVMX as i32) + 1, TEST_EPOCH_SEC),
        Err(Errno::Erange)
    );
    assert_eq!(
        subsys.semctl_setval(OWNER_UID, OWNER_GID, semid, 0, -1, TEST_EPOCH_SEC),
        Err(Errno::Erange)
    );

    subsys
        .semctl_setall(OWNER_UID, OWNER_GID, semid, &[7, 250, SEMVMX], TEST_EPOCH_SEC + 2)
        .unwrap();
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![7, 250, SEMVMX]));
    assert_eq!(
        subsys.semctl_setall(OWNER_UID, OWNER_GID, semid, &[1, SEMVMX + 1, 2], TEST_EPOCH_SEC),
        Err(Errno::Erange)
    );
    assert_eq!(
        subsys.semctl_setall(OWNER_UID, OWNER_GID, semid, &[1, 2], TEST_EPOCH_SEC),
        Err(Errno::Einval)
    );
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![7, 250, SEMVMX]));
}

#[test]
fn test_m101_semop_atomic_multi_sembuf_all_or_nothing_rollback() {
    let subsys = SysvSemSubsystem::new();
    let semid = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 2, IPC_CREAT | 0o600).unwrap();
    subsys.semctl_setall(OWNER_UID, OWNER_GID, semid, &[5, 1], TEST_EPOCH_SEC).unwrap();

    let nowait = IPC_NOWAIT as i16;
    let failing_batch = [sop(0, -3, nowait | SEM_UNDO), sop(1, -2, nowait)];
    assert_eq!(
        subsys.semop_raw(2101, OWNER_UID, OWNER_GID, semid, &failing_batch, TEST_EPOCH_SEC + 5),
        Err(Errno::Eagain)
    );
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![5, 1]));
    assert_eq!(subsys.semctl_getpid(OWNER_UID, OWNER_GID, semid, 0), Ok(0));
    assert_eq!(subsys.semop_calls_count(), 0);
    assert_eq!(subsys.on_process_exit(2101), 0);

    let ok_batch = [sop(0, -3, nowait), sop(1, -1, nowait)];
    subsys.semop_raw(2101, OWNER_UID, OWNER_GID, semid, &ok_batch, TEST_EPOCH_SEC + 6).unwrap();
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![2, 0]));
    assert_eq!(subsys.semctl_getpid(OWNER_UID, OWNER_GID, semid, 0), Ok(2101));
}

#[test]
fn test_m101_semop_zero_wait_barrier() {
    let subsys = SysvSemSubsystem::new();
    let semid = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 1, IPC_CREAT | 0o600).unwrap();
    subsys.semctl_setval(OWNER_UID, OWNER_GID, semid, 0, 2, TEST_EPOCH_SEC).unwrap();

    let zero_wait = [sop(0, 0, IPC_NOWAIT as i16)];
    assert_eq!(
        subsys.semop_raw(2201, OWNER_UID, OWNER_GID, semid, &zero_wait, TEST_EPOCH_SEC + 1),
        Err(Errno::Eagain)
    );

    let drain = [sop(0, -2, IPC_NOWAIT as i16)];
    subsys.semop_raw(2200, OWNER_UID, OWNER_GID, semid, &drain, TEST_EPOCH_SEC + 2).unwrap();
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 0), Ok(0));

    assert_eq!(
        subsys.semop_raw(2201, OWNER_UID, OWNER_GID, semid, &zero_wait, TEST_EPOCH_SEC + 3),
        Ok(())
    );
    assert_eq!(subsys.semctl_getpid(OWNER_UID, OWNER_GID, semid, 0), Ok(2201));
}

#[test]
fn test_m101_sem_undo_automatic_rollback_on_process_exit() {
    let subsys = SysvSemSubsystem::new();
    let semid = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 2, IPC_CREAT | 0o600).unwrap();
    subsys.semctl_setall(OWNER_UID, OWNER_GID, semid, &[1, 10], TEST_EPOCH_SEC).unwrap();

    let daemon_pid = 3301;
    let acquire = [sop(0, -1, SEM_UNDO), sop(1, -4, SEM_UNDO)];
    subsys
        .semop_raw(daemon_pid, OWNER_UID, OWNER_GID, semid, &acquire, TEST_EPOCH_SEC + 1)
        .unwrap();
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![0, 6]));

    let contender_try = [sop(0, -1, IPC_NOWAIT as i16)];
    assert_eq!(
        subsys.semop_raw(3302, OWNER_UID, OWNER_GID, semid, &contender_try, TEST_EPOCH_SEC + 2),
        Err(Errno::Eagain)
    );

    assert_eq!(subsys.on_process_exit(daemon_pid), 2);
    assert_eq!(subsys.exit_rollbacks_count(), 2);
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![1, 10]));
    assert_eq!(subsys.on_process_exit(daemon_pid), 0);
    assert_eq!(
        subsys.semop_raw(3302, OWNER_UID, OWNER_GID, semid, &contender_try, TEST_EPOCH_SEC + 3),
        Ok(())
    );
}

#[test]
fn test_m101_setval_clears_stale_sem_undo_adjustments() {
    let subsys = SysvSemSubsystem::new();
    let semid = subsys.semget_raw(OWNER_UID, OWNER_GID, IPC_PRIVATE, 2, IPC_CREAT | 0o600).unwrap();
    subsys.semctl_setall(OWNER_UID, OWNER_GID, semid, &[5, 5], TEST_EPOCH_SEC).unwrap();

    let worker_pid = 4401;
    let undo_ops = [sop(0, -3, SEM_UNDO), sop(1, -2, SEM_UNDO)];
    subsys
        .semop_raw(worker_pid, OWNER_UID, OWNER_GID, semid, &undo_ops, TEST_EPOCH_SEC + 1)
        .unwrap();
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, semid), Ok(vec![2, 3]));

    // POSIX: SETVAL on sem_num=0 must purge all processes' semadj entries for (semid, 0).
    subsys.semctl_setval(OWNER_UID, OWNER_GID, semid, 0, 10, TEST_EPOCH_SEC + 2).unwrap();

    assert_eq!(subsys.on_process_exit(worker_pid), 1);
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 0), Ok(10));
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 1), Ok(5));
}

#[test]
fn test_m101_semctl_stat_88b_user64_semid_ds_and_rmid_cleanup() {
    let subsys = SysvSemSubsystem::new();
    let key = 0x5107;
    let semid = subsys
        .semget_raw(OWNER_UID, OWNER_GID, key, 3, IPC_CREAT | IPC_EXCL | 0o640)
        .unwrap();
    let op = [sop(2, 4, 0)];
    subsys.semop_raw(5501, OWNER_UID, OWNER_GID, semid, &op, TEST_EPOCH_SEC + 99).unwrap();

    let raw = subsys.semctl_stat_bytes(OWNER_UID, OWNER_GID, semid).unwrap();
    assert_eq!((raw.len(), USER64_SEMID_DS_SIZE), (88, 88));
    assert_eq!(u16::from_le_bytes([raw[SEMID_DS_OFF_NSEMS], raw[SEMID_DS_OFF_NSEMS + 1]]), 3);

    let ds = User64SemidDsWire::decode(&raw).unwrap();
    assert_eq!((ds.uid, ds.gid, ds.cuid, ds.cgid), (OWNER_UID, OWNER_GID, OWNER_UID, OWNER_GID));
    assert_eq!((ds.mode, ds.key, ds.sem_nsems), (0o640, key, 3));
    assert_eq!(ds.sem_otime, (TEST_EPOCH_SEC + 99) as i64);

    assert_eq!(subsys.semctl_rmid(OTHER_UID, semid), Err(Errno::Eperm));
    assert_eq!(subsys.semctl_rmid(OWNER_UID, semid), Ok(()));
    assert_eq!(subsys.semctl_getval(OWNER_UID, OWNER_GID, semid, 0), Err(Errno::Einval));
    assert_eq!(subsys.semctl_stat_bytes(OWNER_UID, OWNER_GID, semid), Err(Errno::Einval));
    assert_eq!(
        subsys.semop_raw(5501, OWNER_UID, OWNER_GID, semid, &op, TEST_EPOCH_SEC + 100),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m101_format_summary_telemetry_counters() {
    let subsys = SysvSemSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "active_sets=0 active_sems=0 semget_calls=0 semop_calls=0 semctl_calls=0 undo_ops=0 exit_rollbacks=0"
    );

    let id_a = subsys.semget_raw(OWNER_UID, OWNER_GID, 0x5180, 2, IPC_CREAT | 0o600).unwrap();
    let id_b = subsys.semget_raw(OWNER_UID, OWNER_GID, 0x5181, 3, IPC_CREAT | 0o600).unwrap();
    subsys.semctl_setall(OWNER_UID, OWNER_GID, id_a, &[4, 8], TEST_EPOCH_SEC).unwrap();

    let ops = [sop(0, -1, SEM_UNDO), sop(1, -3, SEM_UNDO)];
    subsys.semop_raw(7701, OWNER_UID, OWNER_GID, id_a, &ops, TEST_EPOCH_SEC + 1).unwrap();
    assert_eq!(subsys.on_process_exit(7701), 2);
    assert_eq!(subsys.semctl_getall(OWNER_UID, OWNER_GID, id_a), Ok(vec![4, 8]));
    subsys.semctl_rmid(OWNER_UID, id_b).unwrap();

    assert_eq!(
        subsys.format_summary(),
        "active_sets=1 active_sems=2 semget_calls=2 semop_calls=1 semctl_calls=3 undo_ops=2 exit_rollbacks=2"
    );
}

#[test]
fn test_m101_semsys_multiplexer_and_user_vm_wire_roundtrip() {
    let op = sop(1, 7, SEM_UNDO);
    let wire = op.encode();
    assert_eq!((wire.len(), SemOpDesc::decode(&wire)), (SEMBUF_SIZE, Some(op)));

    let subsys = SysvSemSubsystem::new();
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(10109, OWNER_UID, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4900_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let get_frame = bsd_frame(
        SYS_SEMSYS,
        SEMSYS_WHICH_SEMGET as u64,
        IPC_PRIVATE as u64,
        2,
        (IPC_CREAT | 0o600) as u64,
        0,
        0,
    );
    let semid = subsys.handle_sys_semsys(&proc, &get_frame).unwrap();
    proc.task.vm.lock().write_user_bytes(va, &wire).unwrap();
    let op_frame = bsd_frame(SYS_SEMSYS, SEMSYS_WHICH_SEMOP as u64, semid, va, 1, 0, 0);
    subsys.handle_sys_semsys(&proc, &op_frame).unwrap();
    let ctl_frame = bsd_frame(SYS_SEMSYS, SEMSYS_WHICH_SEMCTL as u64, semid, 1, GETVAL as u64, 0, 0);
    assert_eq!(subsys.handle_sys_semsys(&proc, &ctl_frame), Ok(7));
}
