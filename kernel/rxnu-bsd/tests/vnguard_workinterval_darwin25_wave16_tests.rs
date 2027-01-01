#![forbid(unsafe_code)]

//! Wave 16 Track 4 Integration Tests:
//! Darwin 25 `guarded.h` `vnguard` Vnode Guard Policy (`VNG_*`, `VNG_SYSC_*`) &
//! `work_interval.h` Workload ID Flags (`WORK_INTERVAL_WORKLOAD_ID_*`).

use std::sync::{Arc, Mutex};

use rxnu_bsd::errno::Errno;
use rxnu_bsd::guarded_fd::{
    GuardedFdSubsystem, VnodeGuardShard, VNG_ALL, VNG_EXCHDATA, VNG_LINK, VNG_PERMISSIONS,
    VNG_POLICY_NAME, VNG_RENAME_FROM, VNG_RENAME_TO, VNG_SYSC_GET_ATTR, VNG_SYSC_PING,
    VNG_SYSC_SET_GUARD, VNG_TRUNC_OTHER, VNG_UNLINK, VNG_WRITE_OTHER,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::work_interval::WorkIntervalSubsystem;
use rxnu_bsd::work_interval_consts::{
    WORK_INTERVAL_CREATE_PARAMS_SIZE, WORK_INTERVAL_FLAG_JOINABLE,
    WORK_INTERVAL_OPERATION_CREATE2, WORK_INTERVAL_OPERATION_JOIN,
    WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID, WORK_INTERVAL_SET_WORKLOAD_ID_FLAGS_MASK,
    WORK_INTERVAL_WORKLOAD_ID_ALREADY_JOINED, WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED,
    WORK_INTERVAL_WORKLOAD_ID_HAS_ID, WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE,
    WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED, WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn lock_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

fn wi_frame(op: u32, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, 499),
        arg0_rdi: op as u64,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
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
fn test_w16_01_vnguard_constants_and_shard_alignment() {
    assert_eq!(VNG_RENAME_TO, 1 << 0);
    assert_eq!(VNG_RENAME_FROM, 1 << 1);
    assert_eq!(VNG_UNLINK, 1 << 2);
    assert_eq!(VNG_WRITE_OTHER, 1 << 3);
    assert_eq!(VNG_TRUNC_OTHER, 1 << 4);
    assert_eq!(VNG_LINK, 1 << 5);
    assert_eq!(VNG_EXCHDATA, 1 << 6);
    assert_eq!(VNG_PERMISSIONS, 1 << 7);
    assert_eq!(VNG_ALL, 0xFF);
    assert_eq!(VNG_SYSC_PING, 0);
    assert_eq!(VNG_SYSC_SET_GUARD, 1);
    assert_eq!(VNG_SYSC_GET_ATTR, 2);
    assert_eq!(VNG_POLICY_NAME, "vnguard");
    assert_eq!(core::mem::align_of::<VnodeGuardShard>(), 64);
}

#[test]
fn test_w16_02_vnguard_ping_set_get_and_validation() {
    let sub = GuardedFdSubsystem::new();
    let path = "/var/db/w16_guarded.sqlite";
    let guard = 0x564E_4755_4152_4401u64;

    assert_eq!(sub.vnguard_syscall(100, VNG_SYSC_PING, "", 0, 0), Ok(0));
    assert_eq!(sub.vnguard_syscall(100, VNG_SYSC_GET_ATTR, path, 0, 0), Ok(0));
    assert_eq!(
        sub.vnguard_syscall(100, VNG_SYSC_SET_GUARD, path, VNG_UNLINK | 0x100, guard),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.vnguard_syscall(100, VNG_SYSC_SET_GUARD, path, VNG_UNLINK, 0),
        Err(Errno::Einval)
    );
    assert_eq!(sub.vnguard_syscall(100, 99, path, 0, 0), Err(Errno::Einval));

    let flags = VNG_UNLINK | VNG_WRITE_OTHER | VNG_RENAME_FROM;
    assert_eq!(
        sub.vnguard_syscall(100, VNG_SYSC_SET_GUARD, path, flags, guard),
        Ok(flags)
    );
    assert_eq!(sub.active_vnguard_count(), 1);
    assert_eq!(sub.vnguard_syscall(200, VNG_SYSC_GET_ATTR, path, 0, 0), Ok(flags));

    // Wrong guard value cannot modify or clear
    assert_eq!(
        sub.vnguard_syscall(100, VNG_SYSC_SET_GUARD, path, 0, guard ^ 1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.active_vnguard_count(), 1);

    // Matching guard clears
    assert_eq!(sub.vnguard_syscall(100, VNG_SYSC_SET_GUARD, path, 0, guard), Ok(0));
    assert_eq!(sub.active_vnguard_count(), 0);
    assert_eq!(sub.vnguard_syscall(100, VNG_SYSC_GET_ATTR, path, 0, 0), Ok(0));
}

#[test]
fn test_w16_03_vnguard_write_other_owner_vs_other_pid_and_unlink() {
    let sub = GuardedFdSubsystem::new();
    let path = "/etc/w16_protected.conf";
    let guard = 0xCAFE_BABE_1234_5678u64;

    sub.vnguard_syscall(
        501,
        VNG_SYSC_SET_GUARD,
        path,
        VNG_WRITE_OTHER | VNG_TRUNC_OTHER | VNG_UNLINK | VNG_RENAME_TO,
        guard,
    )
    .unwrap();

    // Owner PID allowed for WRITE_OTHER and TRUNC_OTHER
    assert_eq!(sub.check_vnode_guard(501, path, VNG_WRITE_OTHER), Ok(()));
    assert_eq!(sub.check_vnode_guard(501, path, VNG_TRUNC_OTHER), Ok(()));
    assert_eq!(sub.vnguard_violation_count(), 0);

    // Other PID blocked with EPERM for WRITE_OTHER and TRUNC_OTHER
    assert_eq!(
        sub.check_vnode_guard(502, path, VNG_WRITE_OTHER),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.check_vnode_guard(502, path, VNG_TRUNC_OTHER),
        Err(Errno::Eperm)
    );

    // Both owner and other PID blocked for UNLINK and RENAME_TO
    assert_eq!(sub.check_vnode_guard(501, path, VNG_UNLINK), Err(Errno::Eperm));
    assert_eq!(sub.check_vnode_guard(502, path, VNG_RENAME_TO), Err(Errno::Eperm));
    // Unset flag allowed
    assert_eq!(sub.check_vnode_guard(502, path, VNG_LINK), Ok(()));
    assert_eq!(sub.vnguard_violation_count(), 4);
}

#[test]
fn test_w16_04_vnguard_zero_lock_empty_fast_path_and_exit_cleanup() {
    let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sub = GuardedFdSubsystem::new();

    let before = snapshot_lock_stats();
    assert_eq!(sub.check_vnode_guard(1, "/tmp/no_guard", VNG_UNLINK), Ok(()));
    assert_eq!(sub.vnguard_syscall(1, VNG_SYSC_GET_ATTR, "/tmp/no_guard", 0, 0), Ok(0));
    sub.on_process_exit(1);
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!((spin, rw_read, rw_write), (0, 0, 0));

    sub.vnguard_syscall(10, VNG_SYSC_SET_GUARD, "/tmp/a", VNG_UNLINK, 0x11)
        .unwrap();
    sub.vnguard_syscall(10, VNG_SYSC_SET_GUARD, "/tmp/b", VNG_EXCHDATA, 0x22)
        .unwrap();
    sub.vnguard_syscall(20, VNG_SYSC_SET_GUARD, "/tmp/c", VNG_PERMISSIONS, 0x33)
        .unwrap();
    assert_eq!(sub.active_vnguard_count(), 3);

    sub.on_process_exit(10);
    assert_eq!(sub.active_vnguard_count(), 1);
    assert_eq!(sub.check_vnode_guard(99, "/tmp/a", VNG_UNLINK), Ok(()));
    assert_eq!(
        sub.check_vnode_guard(99, "/tmp/c", VNG_PERMISSIONS),
        Err(Errno::Eperm)
    );

    sub.on_process_exit(20);
    assert_eq!(sub.active_vnguard_count(), 0);
}

#[test]
fn test_w16_05_work_interval_workload_id_constants() {
    assert_eq!(WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID, 0x0000_000B);
    assert_eq!(WORK_INTERVAL_WORKLOAD_ID_HAS_ID, 1 << 0);
    assert_eq!(WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED, 1 << 1);
    assert_eq!(WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL, 1 << 2);
    assert_eq!(WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED, 1 << 3);
    assert_eq!(
        WORK_INTERVAL_SET_WORKLOAD_ID_FLAGS_MASK,
        WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED
            | WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL
            | WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED
    );
    assert_eq!(WORK_INTERVAL_WORKLOAD_ID_ALREADY_JOINED, 1 << 31);
}

#[test]
fn test_w16_06_work_interval_set_workload_id_validation_and_already_joined() {
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(1601, 0, Arc::clone(&vfs), false);
    let wi = WorkIntervalSubsystem::new();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (create_va, wlid_va, name_va) = (va, va + 0x40, va + 0x80);

    // Create joinable interval #1 and set workload ID before join
    let mut create_params = [0u8; WORK_INTERVAL_CREATE_PARAMS_SIZE];
    create_params[12..16].copy_from_slice(&WORK_INTERVAL_FLAG_JOINABLE.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(create_va, &create_params).unwrap();
    proc.task.vm.lock().write_user_bytes(name_va, b"com.apple.w16.render\0").unwrap();
    wi.handle_work_interval_ctl(
        &proc,
        10,
        &wi_frame(
            WORK_INTERVAL_OPERATION_CREATE2,
            0,
            create_va,
            WORK_INTERVAL_CREATE_PARAMS_SIZE as u64,
        ),
    )
    .unwrap();
    let raw_c = proc
        .task
        .vm
        .lock()
        .read_user_bytes(create_va, WORK_INTERVAL_CREATE_PARAMS_SIZE)
        .unwrap();
    let wi_id1 = u64::from_le_bytes(raw_c[0..8].try_into().unwrap());

    // Invalid flag outside WORK_INTERVAL_SET_WORKLOAD_ID_FLAGS_MASK -> EINVAL
    let mut params = [0u8; WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE];
    params[0..4].copy_from_slice(&(1u32 << 15).to_le_bytes());
    params[8..16].copy_from_slice(&name_va.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(wlid_va, &params).unwrap();
    assert_eq!(
        wi.handle_work_interval_ctl(
            &proc,
            10,
            &wi_frame(
                WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID,
                wi_id1,
                wlid_va,
                WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE as u64,
            ),
        ),
        Err(Errno::Einval)
    );

    // Valid flags succeed and set WORK_INTERVAL_WORKLOAD_ID_HAS_ID
    let req_flags = WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED | WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED;
    params[0..4].copy_from_slice(&req_flags.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(wlid_va, &params).unwrap();
    assert_eq!(
        wi.handle_work_interval_ctl(
            &proc,
            10,
            &wi_frame(
                WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID,
                wi_id1,
                wlid_va,
                WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE as u64,
            ),
        ),
        Ok(0)
    );
    let out1 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(wlid_va, WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE)
        .unwrap();
    let out_flags1 = u32::from_le_bytes(out1[0..4].try_into().unwrap());
    assert_eq!(out_flags1, req_flags | WORK_INTERVAL_WORKLOAD_ID_HAS_ID);

    // Second call acts as query returning original flags per XNU work_interval.c
    params[0..4].copy_from_slice(&WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(wlid_va, &params).unwrap();
    assert_eq!(
        wi.handle_work_interval_ctl(
            &proc,
            10,
            &wi_frame(
                WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID,
                wi_id1,
                wlid_va,
                WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE as u64,
            ),
        ),
        Ok(0)
    );
    let out2 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(wlid_va, WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE)
        .unwrap();
    let out_flags2 = u32::from_le_bytes(out2[0..4].try_into().unwrap());
    assert_eq!(out_flags2, req_flags | WORK_INTERVAL_WORKLOAD_ID_HAS_ID);

    // Create interval #2, join BEFORE setting workload ID -> ALREADY_JOINED rejects SET_WORKLOAD_ID
    proc.task.vm.lock().write_user_bytes(create_va, &create_params).unwrap();
    wi.handle_work_interval_ctl(
        &proc,
        10,
        &wi_frame(
            WORK_INTERVAL_OPERATION_CREATE2,
            0,
            create_va,
            WORK_INTERVAL_CREATE_PARAMS_SIZE as u64,
        ),
    )
    .unwrap();
    let raw_c2 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(create_va, WORK_INTERVAL_CREATE_PARAMS_SIZE)
        .unwrap();
    let wi_id2 = u64::from_le_bytes(raw_c2[0..8].try_into().unwrap());
    wi.handle_work_interval_ctl(&proc, 11, &wi_frame(WORK_INTERVAL_OPERATION_JOIN, wi_id2, 0, 0))
        .unwrap();

    params[0..4].copy_from_slice(&WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(wlid_va, &params).unwrap();
    assert_eq!(
        wi.handle_work_interval_ctl(
            &proc,
            10,
            &wi_frame(
                WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID,
                wi_id2,
                wlid_va,
                WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE as u64,
            ),
        ),
        Err(Errno::Einval)
    );
}
