#![forbid(unsafe_code)]

//! Wave 45 Track 9 (Phase 337) — Multi-Core Zero-Write-Lock Process `exit()` & `execve()`
//! Teardown Stress Suite Across Sharded Subsystems.

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::coalition_persona::CoalitionPersonaSubsystem;
use rxnu_bsd::kauth_cred::KauthCredCache;
use rxnu_bsd::necp::NecpSubsystem;
use rxnu_bsd::posix_sem::PosixSemSubsystem;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger::RlimitLedgerSubsystem;
use rxnu_bsd::rlimit_ledger_consts::RLIMIT_NOFILE;
use rxnu_bsd::sfi_policy::SfiPolicySubsystem;
use rxnu_bsd::skywalk::SkywalkSubsystem;
use rxnu_bsd::skywalk_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::work_interval::WorkIntervalSubsystem;
use rxnu_bsd::work_interval_consts::{
    WORK_INTERVAL_CREATE_PARAMS_SIZE, WORK_INTERVAL_FLAG_JOINABLE,
    WORK_INTERVAL_OPERATION_CREATE2,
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

fn make_prov_reg(name: &[u8], nx_type: u32) -> NxprovRegWire {
    let mut fixed = [0u8; NXPROV_NAME_MAX];
    fixed[..name.len()].copy_from_slice(name);
    NxprovRegWire {
        nxpreg_version: NXPROV_REG_VERSION_1,
        nxpreg_name: fixed,
        nxpreg_type: nx_type,
        nxpreg_flags: 0,
        nxpreg_tx_rings: 1,
        nxpreg_rx_rings: 1,
        nxpreg_tx_slots: SKYWALK_RING_SLOTS,
        nxpreg_rx_slots: SKYWALK_RING_SLOTS,
        nxpreg_slot_size: SKYWALK_SLOT_BYTES,
    }
}

fn populate_work_interval(wi: &WorkIntervalSubsystem, pid: u32) {
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let mut params = [0u8; WORK_INTERVAL_CREATE_PARAMS_SIZE];
    // wicp_create_flags @ offset 8
    params[8..12].copy_from_slice(&WORK_INTERVAL_FLAG_JOINABLE.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va, &params).unwrap();
    let f = bsd_frame(
        499,
        WORK_INTERVAL_OPERATION_CREATE2 as u64,
        0,
        va,
        WORK_INTERVAL_CREATE_PARAMS_SIZE as u64,
        0,
        0,
    );
    wi.handle_work_interval_ctl(&proc, pid as u64, &f).unwrap();
}

fn populate_skywalk(sw: &SkywalkSubsystem, pid: u32) -> (u64, u64) {
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let ctl_init = NxctlInitWire {
        ni_version: NXCTL_INIT_VERSION_1,
        ni_flags: 0,
        ni_guard_or_uuid: [0u8; SKYWALK_UUID_BYTES],
    };
    proc.task.vm.lock().write_user_bytes(va, &ctl_init.encode()).unwrap();
    let ctl_handle = sw
        .open_nexus_ctl_handle(&proc, &bsd_frame(503, va, NXCTL_INIT_BYTES as u64, 0, 0, 0, 0))
        .unwrap();

    let (reg_va, prov_va, nx_va, ch_va) = (va + 0x40, va + 0x100, va + 0x120, va + 0x200);
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            reg_va,
            &make_prov_reg(b"com.rxnu.w45.upipe", NEXUS_TYPE_USER_PIPE).encode(),
        )
        .unwrap();
    sw.dispatch_nexus_or_channel_syscall(
        &proc,
        SYS_NEXUS_REGISTER,
        Some(ctl_handle),
        &bsd_frame(SYS_NEXUS_REGISTER, ctl_handle, reg_va, NXPROV_REG_BYTES as u64, prov_va, 16, 0),
    )
    .unwrap();

    sw.dispatch_nexus_or_channel_syscall(
        &proc,
        SYS_NEXUS_CREATE,
        Some(ctl_handle),
        &bsd_frame(SYS_NEXUS_CREATE, ctl_handle, prov_va, 16, nx_va, 16, 0),
    )
    .unwrap();

    let nx_uuid: [u8; SKYWALK_UUID_BYTES] = proc
        .task
        .vm
        .lock()
        .read_user_bytes(nx_va, SKYWALK_UUID_BYTES)
        .unwrap()
        .try_into()
        .unwrap();
    let ch_init = ChInitWire {
        ci_version: CH_INIT_VERSION_1,
        ci_ch_mode: 0,
        ci_nx_uuid: nx_uuid,
        ci_nx_port: 0,
        ci_ring_id: 0,
        ci_key: [0u8; 16],
        ci_tx_ring_uaddr_out: 0,
        ci_arena_size_out: 0,
    };
    proc.task.vm.lock().write_user_bytes(ch_va, &ch_init.encode()).unwrap();
    let ch_handle = sw
        .open_channel_handle(&proc, &bsd_frame(510, ch_va, CH_INIT_BYTES as u64, 0, 0, 0, 0))
        .unwrap();
    (ctl_handle, ch_handle)
}

#[test]
fn test_wave45_t9_necp_8thread_zero_writelock_teardown() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let necp = Arc::new(NecpSubsystem::new());
    let client_h = necp.open_client_handle(100, 0).unwrap();
    let session_h = necp.open_session_handle(100, 0, 0).unwrap();
    necp.bind_pid_fd(100, 3, client_h);
    necp.bind_pid_fd(100, 4, session_h);

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u32..8 {
        let necp_c = Arc::clone(&necp);
        handles.push(thread::spawn(move || {
            let start = 5000 + t * 16;
            for pid in start..start + 16 {
                necp_c.cleanup_for_pid(pid);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(rw_write, 0, "NECP teardown took rw_write={rw_write}");
    assert_eq!(spin, 0, "NECP teardown took spin={spin}");
    assert!(rw_read > 0, "expected NECP read-only shard checks");

    assert_eq!(necp.lookup_pid_fd(100, 3), Some(client_h));
    assert_eq!(necp.lookup_pid_fd(100, 4), Some(session_h));
    necp.cleanup_for_pid(100);
    assert_eq!(necp.lookup_pid_fd(100, 3), None);
    assert_eq!(necp.lookup_pid_fd(100, 4), None);
    assert_eq!(necp.is_session_handle(client_h), None);
    assert_eq!(necp.is_session_handle(session_h), None);
}

#[test]
fn test_wave45_t9_work_interval_8thread_zero_writelock_teardown() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let wi = Arc::new(WorkIntervalSubsystem::new());
    populate_work_interval(&wi, 100);
    assert_eq!(wi.active_count(), 1);

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u32..8 {
        let wi_c = Arc::clone(&wi);
        handles.push(thread::spawn(move || {
            let start = 5000 + t * 16;
            for pid in start..start + 16 {
                wi_c.cleanup_for_pid(pid);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, _rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(rw_write, 0, "WorkInterval teardown took rw_write={rw_write}");
    assert_eq!(spin, 0, "WorkInterval teardown took spin={spin}");
    assert_eq!(wi.active_count(), 1);

    wi.cleanup_for_pid(100);
    assert_eq!(wi.active_count(), 0);
}

#[test]
fn test_wave45_t9_skywalk_8thread_zero_writelock_teardown() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let sw = Arc::new(SkywalkSubsystem::new());
    let (ctl_h, ch_h) = populate_skywalk(&sw, 100);
    assert!(sw.is_nexus_ctl_handle(ctl_h));
    assert!(sw.is_channel_handle(ch_h));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u32..8 {
        let sw_c = Arc::clone(&sw);
        handles.push(thread::spawn(move || {
            let start = 5000 + t * 16;
            for pid in start..start + 16 {
                sw_c.cleanup_for_pid(pid);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(rw_write, 0, "Skywalk teardown took rw_write={rw_write}");
    assert_eq!(spin, 0, "Skywalk teardown took spin={spin}");
    assert!(rw_read > 0);
    assert!(sw.is_nexus_ctl_handle(ctl_h));
    assert!(sw.is_channel_handle(ch_h));

    sw.cleanup_for_pid(100);
    assert!(!sw.is_nexus_ctl_handle(ctl_h));
    assert!(!sw.is_channel_handle(ch_h));
}

#[test]
fn test_wave45_t9_sfi_posix_sem_rlimit_kauth_8thread_zero_writelock_teardown() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let sfi = Arc::new(SfiPolicySubsystem::new());
    let sem = Arc::new(PosixSemSubsystem::new());
    let rlim = Arc::new(RlimitLedgerSubsystem::new());
    let kauth = Arc::new(KauthCredCache::new());

    // Populate background daemon PID 100 in every subsystem so none are globally empty.
    assert!(sfi.apply_task_policy(100, 1, &[1, 0]));
    let sem_h = sem.sem_open(100, "/w45_bg_daemon", 0x0200, 0o600, 1).unwrap();
    let _ = sem_h;
    rlim.set_rlimit_pair(100, 0, RLIMIT_NOFILE as u32, 4096, 8192).unwrap();
    let vfs = RamFs::new(true);
    let p100 = BsdProcess::spawn_new(100, 0, vfs, false);
    kauth.apply_exec_setugid(&p100, Some(501), Some(501));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u32..8 {
        let sfi_c = Arc::clone(&sfi);
        let sem_c = Arc::clone(&sem);
        let rlim_c = Arc::clone(&rlim);
        let kauth_c = Arc::clone(&kauth);
        handles.push(thread::spawn(move || {
            let start = 5000 + t * 16;
            for pid in start..start + 16 {
                sfi_c.remove_pid(pid);
                sem_c.close_all_for_pid(pid);
                rlim_c.cleanup_on_exit(pid);
                kauth_c.cleanup_for_pid(pid);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(rw_write, 0, "multi-subsystem teardown took rw_write={rw_write}");
    assert_eq!(spin, 0, "multi-subsystem teardown took spin={spin}");
    assert!(rw_read > 0);

    // Verify PID 100 state is untouched and then properly removed on exit.
    assert_eq!(rlim.get_rlimit_pair(100, RLIMIT_NOFILE as u32).unwrap().cur, 4096);
    assert_eq!(sem.lookup_handle(100, sem_h).unwrap().open_handle_count(), 1);
    let (by_pid_before, _, _, _) = kauth.stats();
    assert!(by_pid_before >= 1);

    sfi.remove_pid(100);
    sem.close_all_for_pid(100);
    rlim.cleanup_on_exit(100);
    kauth.cleanup_for_pid(100);

    assert!(sem.lookup_handle(100, sem_h).is_err());
    let (by_pid_after, _, _, _) = kauth.stats();
    assert_eq!(by_pid_after, by_pid_before.saturating_sub(1));
    assert!(rlim.get_rlimit_pair(100, RLIMIT_NOFILE as u32).unwrap().cur != 4096);
}

#[test]
fn test_wave45_t9_coalition_persona_exit_guard_preserves_kernel_accounting() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let cp = Arc::new(CoalitionPersonaSubsystem::new());
    // PID 5001 has no pid_coalition or pid_persona mapping; only kernel coalition exists.
    let before = snapshot_lock_stats();
    cp.record_process_exit(5001);
    let after = snapshot_lock_stats();
    let (spin, rw_read, rw_write) = lock_deltas(&before, &after);
    assert_eq!(spin, 0);
    assert!(rw_read >= 3, "expected read checks on pid_coalition, coalition, and pid_persona shards");
    // Only the kernel coalition write to bump tasks_exited should occur (at most 1 write).
    assert!(rw_write <= 1, "expected at most 1 rw_write for kernel coalition stats, got {rw_write}");
}

#[test]
fn test_wave45_t9_pid100_all_subsystems_functional_cleanup_accuracy() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let necp = NecpSubsystem::new();
    let wi = WorkIntervalSubsystem::new();
    let sw = SkywalkSubsystem::new();
    let sfi = SfiPolicySubsystem::new();
    let sem = PosixSemSubsystem::new();
    let rlim = RlimitLedgerSubsystem::new();
    let kauth = KauthCredCache::new();

    let h = necp.open_client_handle(100, 0).unwrap();
    necp.bind_pid_fd(100, 7, h);
    populate_work_interval(&wi, 100);
    let (ctl_h, ch_h) = populate_skywalk(&sw, 100);
    assert!(sfi.apply_task_policy(100, 1, &[2, 0]));
    let sem_h = sem.sem_open(100, "/w45_func_clean", 0x0200, 0o600, 2).unwrap();
    rlim.set_rlimit_pair(100, 0, RLIMIT_NOFILE as u32, 2048, 4096).unwrap();
    let p100 = BsdProcess::spawn_new(100, 0, RamFs::new(true), false);
    kauth.apply_exec_setugid(&p100, Some(502), Some(502));

    // Teardown unrelated PIDs first -> PID 100 must remain intact.
    for other in [99u32, 101, 5000, 5127] {
        necp.cleanup_for_pid(other);
        wi.cleanup_for_pid(other);
        sw.cleanup_for_pid(other);
        sfi.remove_pid(other);
        sem.close_all_for_pid(other);
        rlim.cleanup_on_exit(other);
        kauth.cleanup_for_pid(other);
    }
    assert_eq!(necp.lookup_pid_fd(100, 7), Some(h));
    assert_eq!(wi.active_count(), 1);
    assert!(sw.is_nexus_ctl_handle(ctl_h));
    assert!(sw.is_channel_handle(ch_h));
    assert!(sem.lookup_handle(100, sem_h).is_ok());
    assert_eq!(rlim.get_rlimit_pair(100, RLIMIT_NOFILE as u32).unwrap().cur, 2048);

    // Teardown PID 100 -> all entries must be reclaimed.
    necp.cleanup_for_pid(100);
    wi.cleanup_for_pid(100);
    sw.cleanup_for_pid(100);
    sfi.remove_pid(100);
    sem.close_all_for_pid(100);
    rlim.cleanup_on_exit(100);
    kauth.cleanup_for_pid(100);

    assert_eq!(necp.lookup_pid_fd(100, 7), None);
    assert_eq!(wi.active_count(), 0);
    assert!(!sw.is_nexus_ctl_handle(ctl_h));
    assert!(!sw.is_channel_handle(ch_h));
    assert!(sem.lookup_handle(100, sem_h).is_err());
    assert_ne!(rlim.get_rlimit_pair(100, RLIMIT_NOFILE as u32).unwrap().cur, 2048);
}
