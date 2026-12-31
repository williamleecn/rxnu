//! Stage M117 (`v22.2.0`) — External Host Integration Tests for Darwin Per-Thread Kauth Identity
//! Override (`#285 settid`, `#286 gettid`, `#311 settid_with_pid`), Per-Thread 128-Bit GUID
//! Supplementary & Workgroup Vectors (`#287 setsgroups`, `#288 getsgroups`, `#289 setwgroups`,
//! `#290 getwgroups`), `#327 issetugid` (`P_SUGID`) Credential Taint State Machine, and
//! `sysctl kern.thread_cred_ugid_summary` (`[1, 198]`) Telemetry (`0` APFS touches).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::thread_cred_ugid::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;
const STAFF_GID: u32 = 20;

fn bsd_frame(num: u32, a0: u64, a1: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: 0,
        arg3_r10: 0,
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
fn test_m117_01_constants_and_kauth_revert_sentinels() {
    assert_eq!(SYS_SETTID, 285);
    assert_eq!(SYS_GETTID, 286);
    assert_eq!(SYS_SETSGROUPS, 287);
    assert_eq!(SYS_GETSGROUPS, 288);
    assert_eq!(SYS_SETWGROUPS, 289);
    assert_eq!(SYS_GETWGROUPS, 290);
    assert_eq!(SYS_SETTID_WITH_PID, 311);
    assert_eq!(SYS_ISSETUGID, 327);
    assert_eq!(KERN_THREAD_CRED_UGID_SUMMARY_OID, 198);
    assert_eq!(KAUTH_UID_NONE, 0xFFFF_FF9B);
    assert_eq!(KAUTH_GID_NONE, 0xFFFF_FF9B);
    assert_eq!((GUID_WIRE_BYTES, MAX_GUID_GROUP_ENTRIES, MAX_GUID_GROUPS_BUF_BYTES), (16, 16, 256));
}

#[test]
fn test_m117_02_settid_and_gettid_raw_privilege_no_nesting_and_revert() {
    let subsys = ThreadCredUgidSubsystem::new();
    let (pid, tid_a, tid_b) = (11702u32, 0x1001u64, 0x1002u64);

    assert_eq!(subsys.gettid_raw(pid, tid_a), Err(Errno::Esrch));
    assert_eq!(subsys.settid_raw(0, pid, tid_a, KAUTH_UID_NONE, KAUTH_GID_NONE), Err(Errno::Eperm));
    assert_eq!(subsys.settid_raw(NON_ROOT_EUID, pid, tid_a, NON_ROOT_EUID, STAFF_GID), Err(Errno::Eperm));
    assert_eq!(subsys.settid_raw(0, pid, tid_a, KAUTH_UID_NONE, STAFF_GID), Err(Errno::Einval));
    assert_eq!(subsys.settid_raw(0, pid, tid_a, NON_ROOT_EUID, KAUTH_GID_NONE), Err(Errno::Einval));
    assert_eq!(subsys.active_overrides_count(), 0);

    // Install `(501, 20)` override on `(pid, tid_a)`.
    assert_eq!(subsys.settid_raw(0, pid, tid_a, NON_ROOT_EUID, STAFF_GID), Ok(()));
    assert_eq!(subsys.active_overrides_count(), 1);
    assert_eq!(
        subsys.get_override(pid, tid_a),
        Some(ThreadIdentityOverride {
            uid: NON_ROOT_EUID,
            gid: STAFF_GID,
            assumed_pid: None,
        })
    );

    // Reject nested `settid_raw` before revert (`Eperm`), and verify sibling thread isolation.
    assert_eq!(subsys.settid_raw(0, pid, tid_a, 502, 80), Err(Errno::Eperm));
    assert_eq!(subsys.gettid_raw(pid, tid_b), Err(Errno::Esrch));
    assert_eq!(subsys.gettid_raw(pid, tid_a), Ok((NON_ROOT_EUID, STAFF_GID)));

    // Cleanly revert via `(KAUTH_UID_NONE, KAUTH_GID_NONE)`.
    assert_eq!(subsys.settid_raw(0, pid, tid_a, KAUTH_UID_NONE, KAUTH_GID_NONE), Ok(()));
    assert_eq!(subsys.active_overrides_count(), 0);
    assert_eq!(subsys.get_override(pid, tid_a), None);
    assert_eq!(subsys.gettid_raw(pid, tid_a), Err(Errno::Esrch));
}

#[test]
fn test_m117_03_settid_with_pid_raw_assume_revert_and_missing_target_esrch() {
    let subsys = ThreadCredUgidSubsystem::new();
    let (pid, tid, target_pid) = (11703u32, 0x2001u64, 9050u32);

    assert_eq!(
        subsys.settid_with_pid_raw(NON_ROOT_EUID, pid, tid, target_pid, Some((502, 80)), 1),
        Err(Errno::Eperm)
    );
    assert_eq!(subsys.settid_with_pid_raw(0, pid, tid, 0, Some((502, 80)), 1), Err(Errno::Einval));
    assert_eq!(subsys.settid_with_pid_raw(0, pid, tid, target_pid, None, 1), Err(Errno::Esrch));
    assert_eq!(subsys.settid_with_pid_raw(0, pid, tid, 0, None, 0), Err(Errno::Eperm));

    // Assume (`assume = 1`) credentials of `target_pid`.
    assert_eq!(
        subsys.settid_with_pid_raw(0, pid, tid, target_pid, Some((502, 80)), 1),
        Ok(())
    );
    assert_eq!(subsys.active_overrides_count(), 1);
    assert_eq!(subsys.gettid_raw(pid, tid), Ok((502, 80)));
    assert_eq!(
        subsys.get_override(pid, tid),
        Some(ThreadIdentityOverride {
            uid: 502,
            gid: 80,
            assumed_pid: Some(target_pid),
        })
    );
    assert_eq!(
        subsys.settid_with_pid_raw(0, pid, tid, target_pid, Some((503, 80)), 1),
        Err(Errno::Eperm)
    );

    // Revert (`assume = 0`) cleanly clears the override.
    assert_eq!(subsys.settid_with_pid_raw(0, pid, tid, 0, None, 0), Ok(()));
    assert_eq!(subsys.active_overrides_count(), 0);
    assert_eq!(subsys.gettid_raw(pid, tid), Err(Errno::Esrch));
}

#[test]
fn test_m117_04_guid_groups_raw_16b_alignment_capacity_and_sgroups_wgroups_isolation() {
    let subsys = ThreadCredUgidSubsystem::new();
    let (pid, tid) = (11704u32, 0x3001u64);
    let guid_pair = [0xAAu8; 32];
    let max_guids = [0x55u8; MAX_GUID_GROUPS_BUF_BYTES];
    let oversized_aligned = [0x11u8; MAX_GUID_GROUPS_BUF_BYTES + GUID_WIRE_BYTES];

    assert_eq!(
        subsys.set_guid_groups_raw(NON_ROOT_EUID, pid, tid, false, &guid_pair),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.set_guid_groups_raw(NON_ROOT_EUID, pid, tid, true, &guid_pair),
        Err(Errno::Eperm)
    );

    // Validate `Einval` on non-multiple of 16 bytes or `> 256` bytes for both supplementary & workgroups.
    for is_wg in [false, true] {
        for bad_len in [1usize, 15, 17, 31, 255, 257] {
            let bad_buf = vec![0x42u8; bad_len];
            assert_eq!(
                subsys.set_guid_groups_raw(0, pid, tid, is_wg, &bad_buf),
                Err(Errno::Einval)
            );
        }
        assert_eq!(
            subsys.set_guid_groups_raw(0, pid, tid, is_wg, &oversized_aligned),
            Err(Errno::Einval)
        );
    }

    assert_eq!(subsys.set_guid_groups_raw(0, pid, tid, false, &guid_pair), Ok(()));
    assert_eq!(subsys.set_guid_groups_raw(0, pid, tid, true, &max_guids), Ok(()));
    assert_eq!(subsys.get_guid_groups_raw(pid, tid, false), guid_pair);
    assert_eq!(subsys.get_guid_groups_raw(pid, tid, true), max_guids);

    // Empty slice clears supplementary groups without disturbing workgroups.
    assert_eq!(subsys.set_guid_groups_raw(0, pid, tid, false, &[]), Ok(()));
    assert!(subsys.get_guid_groups_raw(pid, tid, false).is_empty());
    assert_eq!(subsys.get_guid_groups_raw(pid, tid, true).len(), MAX_GUID_GROUPS_BUF_BYTES);
}

#[test]
fn test_m117_05_issetugid_raw_mark_fork_inheritance_and_clear_on_exec() {
    let subsys = ThreadCredUgidSubsystem::new();
    let (parent_pid, child_pid, clean_pid, clean_child) = (11705u32, 11706u32, 11707u32, 11708u32);

    assert_eq!(subsys.issetugid_raw(parent_pid), 0);
    assert!(!subsys.is_pid_tainted(parent_pid));
    assert_eq!(subsys.tainted_pids_count(), 0);

    subsys.mark_issetugid_tainted(parent_pid);
    assert!(subsys.is_pid_tainted(parent_pid));
    assert_eq!(subsys.tainted_pids_count(), 1);
    assert_eq!(subsys.issetugid_raw(parent_pid), 1);

    subsys.inherit_issetugid_on_fork(parent_pid, child_pid);
    subsys.inherit_issetugid_on_fork(clean_pid, clean_child);
    assert_eq!(subsys.tainted_pids_count(), 2);
    assert_eq!(subsys.issetugid_raw(child_pid), 1);
    assert_eq!(subsys.issetugid_raw(clean_child), 0);

    subsys.clear_issetugid_on_exec(parent_pid);
    assert_eq!(subsys.issetugid_raw(parent_pid), 0);
    assert_eq!(subsys.issetugid_raw(child_pid), 1);
    assert_eq!(subsys.tainted_pids_count(), 1);
}

#[test]
fn test_m117_06_on_thread_exit_and_on_process_exit_reclamation() {
    let subsys = ThreadCredUgidSubsystem::new();
    let (pid_a, pid_b) = (11710u32, 11711u32);
    let (tid_1, tid_2) = (0x4001u64, 0x4002u64);

    subsys.settid_raw(0, pid_a, tid_1, 501, 20).unwrap();
    subsys.settid_raw(0, pid_a, tid_2, 502, 20).unwrap();
    subsys.settid_raw(0, pid_b, tid_1, 503, 20).unwrap();
    subsys.set_guid_groups_raw(0, pid_a, tid_1, false, &[0x11u8; 16]).unwrap();
    subsys.set_guid_groups_raw(0, pid_a, tid_2, true, &[0x22u8; 16]).unwrap();
    subsys.set_guid_groups_raw(0, pid_b, tid_1, false, &[0x33u8; 16]).unwrap();
    subsys.mark_issetugid_tainted(pid_a);
    subsys.mark_issetugid_tainted(pid_b);
    assert_eq!((subsys.active_overrides_count(), subsys.tainted_pids_count()), (3, 2));

    subsys.on_thread_exit(pid_a, tid_1);
    assert_eq!(subsys.active_overrides_count(), 2);
    assert_eq!(subsys.gettid_raw(pid_a, tid_1), Err(Errno::Esrch));
    assert!(subsys.get_guid_groups_raw(pid_a, tid_1, false).is_empty());
    assert_eq!(subsys.gettid_raw(pid_a, tid_2), Ok((502, 20)));

    subsys.on_process_exit(pid_a);
    assert_eq!((subsys.active_overrides_count(), subsys.tainted_pids_count()), (1, 1));
    assert_eq!(subsys.gettid_raw(pid_a, tid_2), Err(Errno::Esrch));
    assert!(subsys.get_guid_groups_raw(pid_a, tid_2, true).is_empty());
    assert_eq!(subsys.issetugid_raw(pid_a), 0);
    assert_eq!(subsys.gettid_raw(pid_b, tid_1), Ok((503, 20)));
    assert_eq!(subsys.get_guid_groups_raw(pid_b, tid_1, false), vec![0x33u8; 16]);
    assert_eq!(subsys.issetugid_raw(pid_b), 1);
}

#[test]
fn test_m117_07_user_vm_trapframe_handlers_settid_gettid_and_settid_with_pid() {
    let vfs = RamFs::new(false);
    let subsys = ThreadCredUgidSubsystem::new();
    let root_proc = BsdProcess::spawn_new(11720, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11721, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5100_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (uid_va, gid_va) = (va, va + 8);

    assert_eq!(
        subsys.handle_sys_gettid(&root_proc, &bsd_frame(SYS_GETTID, uid_va, gid_va), false),
        Err(Errno::Esrch)
    );
    assert_eq!(
        subsys.handle_sys_gettid(&user_proc, &bsd_frame(SYS_GETTID, 0, 0), true),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_settid(&user_proc, &bsd_frame(SYS_SETTID, 501, 20)),
        Err(Errno::Eperm)
    );

    assert_eq!(
        subsys.handle_sys_settid(&root_proc, &bsd_frame(SYS_SETTID, NON_ROOT_EUID as u64, STAFF_GID as u64)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_gettid(&root_proc, &bsd_frame(SYS_GETTID, 0, gid_va), false),
        Err(Errno::Efault)
    );
    assert_eq!(
        subsys.handle_sys_gettid(&root_proc, &bsd_frame(SYS_GETTID, uid_va, gid_va), false),
        Ok(0)
    );
    {
        let mut vm = root_proc.task.vm.lock();
        let out_uid = u32::from_le_bytes(vm.read_user_bytes(uid_va, 4).unwrap().try_into().unwrap());
        let out_gid = u32::from_le_bytes(vm.read_user_bytes(gid_va, 4).unwrap().try_into().unwrap());
        assert_eq!((out_uid, out_gid), (NON_ROOT_EUID, STAFF_GID));
    }

    assert_eq!(
        subsys.handle_sys_settid(
            &root_proc,
            &bsd_frame(SYS_SETTID, KAUTH_UID_NONE as u64, KAUTH_GID_NONE as u64)
        ),
        Ok(0)
    );

    // `#311 settid_with_pid`: missing target `Esrch`, assume `user_proc.pid`, and revert (`assume = 0`).
    assert_eq!(
        subsys.handle_sys_settid_with_pid(&root_proc, &bsd_frame(SYS_SETTID_WITH_PID, 99_999, 1)),
        Err(Errno::Esrch)
    );
    assert_eq!(
        subsys.handle_sys_settid_with_pid(
            &root_proc,
            &bsd_frame(SYS_SETTID_WITH_PID, user_proc.pid as u64, 1)
        ),
        Ok(0)
    );
    assert_eq!(subsys.active_overrides_count(), 1);
    assert_eq!(
        subsys.handle_sys_settid_with_pid(&root_proc, &bsd_frame(SYS_SETTID_WITH_PID, 0, 0)),
        Ok(0)
    );
    assert_eq!(subsys.active_overrides_count(), 0);
}

#[test]
fn test_m117_08_user_vm_trapframe_handlers_guid_groups_issetugid_and_format_summary() {
    let vfs = RamFs::new(false);
    let subsys = ThreadCredUgidSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "active_overrides=0 tainted_pids=0 settid_calls=0 gettid_calls=0 group_ops=0 issetugid_calls=0"
    );

    let root_proc = BsdProcess::spawn_new(11730, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11731, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (s_in_va, w_in_va, len_va, out_va) = (va, va + 0x40, va + 0x80, va + 0x100);

    let s_guids = [0xA5u8; 32];
    let w_guids = [0x5Au8; 16];
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(s_in_va, &s_guids).unwrap();
        vm.write_user_bytes(w_in_va, &w_guids).unwrap();
        vm.write_user_bytes(len_va, &256u32.to_le_bytes()).unwrap();
    }

    assert_eq!(
        subsys.handle_sys_setsgroups(&user_proc, &bsd_frame(SYS_SETSGROUPS, 16, s_in_va)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.handle_sys_setsgroups(&root_proc, &bsd_frame(SYS_SETSGROUPS, 24, s_in_va)),
        Err(Errno::Einval)
    );
    assert_eq!(
        subsys.handle_sys_setsgroups(&root_proc, &bsd_frame(SYS_SETSGROUPS, 32, 0)),
        Err(Errno::Efault)
    );

    assert_eq!(
        subsys.handle_sys_setsgroups(&root_proc, &bsd_frame(SYS_SETSGROUPS, 32, s_in_va)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_setwgroups(&root_proc, &bsd_frame(SYS_SETWGROUPS, 16, w_in_va)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_getsgroups(&root_proc, &bsd_frame(SYS_GETSGROUPS, len_va, out_va)),
        Ok(0)
    );
    {
        let mut vm = root_proc.task.vm.lock();
        let got_len = u32::from_le_bytes(vm.read_user_bytes(len_va, 4).unwrap().try_into().unwrap());
        assert_eq!(got_len, 32);
        assert_eq!(vm.read_user_bytes(out_va, 32).unwrap().as_slice(), &s_guids);
    }
    assert_eq!(
        subsys.handle_sys_getwgroups(&root_proc, &bsd_frame(SYS_GETWGROUPS, len_va, out_va)),
        Ok(0)
    );
    {
        let mut vm = root_proc.task.vm.lock();
        let got_len = u32::from_le_bytes(vm.read_user_bytes(len_va, 4).unwrap().try_into().unwrap());
        assert_eq!(got_len, 16);
        assert_eq!(vm.read_user_bytes(out_va, 16).unwrap().as_slice(), &w_guids);
    }

    // `#285 settid` + `#286 gettid` + `#327 issetugid` populate remaining telemetry fields.
    subsys.handle_sys_settid(&root_proc, &bsd_frame(SYS_SETTID, 501, 20)).unwrap();
    subsys.handle_sys_gettid(&root_proc, &bsd_frame(SYS_GETTID, va + 0x200, va + 0x208), false).unwrap();
    assert_eq!(subsys.handle_sys_issetugid(&root_proc, &bsd_frame(SYS_ISSETUGID, 0, 0)), Ok(0));
    subsys.mark_issetugid_tainted(root_proc.pid);
    assert_eq!(subsys.handle_sys_issetugid(&root_proc, &bsd_frame(SYS_ISSETUGID, 0, 0)), Ok(1));

    let expected =
        "active_overrides=1 tainted_pids=1 settid_calls=1 gettid_calls=1 group_ops=4 issetugid_calls=2";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
