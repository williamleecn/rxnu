//! Wave 10 Track 10 — Integration Tests for Lock-Free Zero-Active & 16-Shard `IrqRwLock`
//! Fast-Paths across `EndpointSec`, `BsmAudit`, `OsReason`, `ProcUuidPolicy`, `SfiPolicy`,
//! and `MacLabel` Subsystems.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::bsm_audit::{
    BsmAuditKauthSubsystem, AUC_AUDITING, AUC_NOAUDIT, A_GETCOND, A_GETPOLICY, A_SETCOND,
    SYS_AUDIT, SYS_AUDITON_CMD,
};
use rxnu_bsd::endpoint_sec::EndpointSecSubsystem;
use rxnu_bsd::endpoint_sec_consts::{
    es_event_bit, ES_AUTH_RESULT_ALLOW, ES_AUTH_RESULT_DENY, ES_EVENT_TYPE_AUTH_OPEN,
    ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK,
};
use rxnu_bsd::mac_label::{
    MacLabelSubsystem, MAC_DEFAULT_PROC_LABEL, MAC_DEFAULT_VNODE_LABEL,
};
use rxnu_bsd::os_reason::OsReasonSubsystem;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{
    THREAD_QOS_BACKGROUND, THREAD_QOS_USER_INITIATED, THREAD_QOS_USER_INTERACTIVE,
};
use rxnu_bsd::sfi_policy::SfiPolicySubsystem;
use rxnu_bsd::sfi_policy_consts::{
    SFI_CLASS_DARWIN_BG, SFI_CLASS_DEFAULT, SFI_FULL_DUTY_PERMILLE, TASK_BACKGROUND_APPLICATION,
    TASK_CATEGORY_POLICY,
};
use rxnu_bsd::uuid_policy::{
    ProcUuidPolicySubsystem, ENTITLEMENT_NONE, PROC_UUID_NO_CELLULAR,
    PROC_UUID_POLICY_FLAGS_NONE, PROC_UUID_POLICY_OPERATION_ADD,
    PROC_UUID_POLICY_OPERATION_CLEAR, PROC_UUID_POLICY_OPERATION_REMOVE, UUID_BYTE_LEN,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;

fn total_locks(s: LockStatSnapshot) -> u64 {
    s.spin_fast
        + s.spin_contended
        + s.rw_read_fast
        + s.rw_read_contended
        + s.rw_write_fast
        + s.rw_write_contended
}

fn lock_delta(before: LockStatSnapshot, after: LockStatSnapshot) -> u64 {
    total_locks(after).saturating_sub(total_locks(before))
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

fn make_root_proc(pid: u32) -> Arc<BsdProcess> {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    proc.euid.store(0, core::sync::atomic::Ordering::Release);
    proc.ruid.store(0, core::sync::atomic::Ordering::Release);
    let _ = proc
        .task
        .vm
        .lock()
        .map_fixed_overwrite_range(0x10_0000, 0x2000, &[0u8; 0x2000], VmProt::RW);
    proc
}

#[test]
fn test_wave10_zero_lock_fastpaths_all_six_subsystems() {
    let es = EndpointSecSubsystem::new();
    let osr = OsReasonSubsystem::new();
    let uuid_pol = ProcUuidPolicySubsystem::new();
    let sfi = SfiPolicySubsystem::new();
    let mac = MacLabelSubsystem::new();
    let bsm = BsmAuditKauthSubsystem::new();

    // Prime TLS / lazy CPU stats slot once before taking baseline.
    let _ = snapshot_lock_stats();
    let sample_uuid: [u8; UUID_BYTE_LEN] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    // 1. EndpointSec unsubscribed/empty fast-paths (0 locks)
    let b0 = snapshot_lock_stats();
    assert!(es
        .evaluate_auth_event(ES_EVENT_TYPE_AUTH_OPEN, 42, 1, 0, "/etc/hosts")
        .is_ok());
    es.record_notify_fork(1, 42, 0);
    es.record_notify_event(ES_EVENT_TYPE_NOTIFY_EXEC, 42, 1, 0, "/bin/ls");
    assert_eq!(es.auth_cache_len(), 0);
    assert_eq!(es.es_event_ring_len(), 0);
    assert_eq!(es.system_event_ring_len(), 0);
    assert!(es.pop_event().is_none());
    assert!(es.recent_system_events().is_empty());
    assert!(es.last_system_event().is_none());
    assert_eq!(lock_delta(b0, snapshot_lock_stats()), 0);

    // 2. OsReason empty fast-paths (0 locks)
    let b1 = snapshot_lock_stats();
    assert_eq!(osr.ring_len(), 0);
    assert!(osr.recent_records().is_empty());
    assert!(osr.last_record().is_none());
    let _ = osr.telemetry_summary();
    assert_eq!(lock_delta(b1, snapshot_lock_stats()), 0);

    // 3. ProcUuidPolicy empty fast-paths (0 locks)
    let b2 = snapshot_lock_stats();
    assert_eq!(uuid_pol.active_entry_count(), 0);
    assert!(uuid_pol.lookup_uuid_flags(&sample_uuid).is_none());
    assert_eq!(uuid_pol.lookup_uuid_entitlements(&sample_uuid), ENTITLEMENT_NONE);
    assert_eq!(lock_delta(b2, snapshot_lock_stats()), 0);

    // 4. SfiPolicy empty fast-paths (0 locks)
    let b3 = snapshot_lock_stats();
    assert_eq!(sfi.window_usec(), 0);
    assert_eq!(sfi.class_offtime_usec(SFI_CLASS_DARWIN_BG), 0);
    assert_eq!(
        sfi.evaluate_duty_cycle_permille(SFI_CLASS_DARWIN_BG),
        SFI_FULL_DUTY_PERMILLE
    );
    assert_eq!(sfi.effective_qos_ceiling(77), THREAD_QOS_USER_INTERACTIVE);
    assert_eq!(
        sfi.clamp_thread_qos(77, THREAD_QOS_USER_INITIATED),
        THREAD_QOS_USER_INITIATED
    );
    assert_eq!(sfi.clamp_thread_qos(77, 99), THREAD_QOS_USER_INTERACTIVE);
    assert_eq!(sfi.classify_pid_sfi_class(77), SFI_CLASS_DEFAULT);
    sfi.inherit_on_fork(77, 78);
    sfi.remove_pid(77);
    let _ = sfi.telemetry_summary();
    assert_eq!(lock_delta(b3, snapshot_lock_stats()), 0);

    // 5. MacLabel empty fast-paths (0 locks)
    let b4 = snapshot_lock_stats();
    assert_eq!(mac.lookup_proc_label(55), MAC_DEFAULT_PROC_LABEL);
    assert_eq!(mac.lookup_path_label("/etc/hosts"), MAC_DEFAULT_VNODE_LABEL);
    mac.inherit_proc_label_on_fork(55, 56);
    mac.cleanup_pid(55);
    assert_eq!(lock_delta(b4, snapshot_lock_stats()), 0);

    // 6. BsmAudit atomic reads & disabled condition check (0 audit locks)
    let proc = make_root_proc(100);
    assert_eq!(bsm.audit_condition(), AUC_AUDITING);
    assert_eq!(bsm.active_session_count(), 1);
    let set_cond_va = 0x10_0000u64;
    proc.task
        .vm
        .lock()
        .write_user_bytes(set_cond_va, &AUC_NOAUDIT.to_le_bytes())
        .unwrap();
    assert_eq!(
        bsm.handle_audit_syscall(
            &proc,
            SYS_AUDITON_CMD,
            &bsd_frame(SYS_AUDITON_CMD, A_SETCOND as u64, set_cond_va, 4, 0, 0, 0)
        ),
        Ok(0)
    );
    assert_eq!(bsm.audit_condition(), AUC_NOAUDIT);

    let b5 = snapshot_lock_stats();
    assert_eq!(bsm.audit_condition(), AUC_NOAUDIT);
    assert_eq!(bsm.total_records_count(), 0);
    assert_eq!(lock_delta(b5, snapshot_lock_stats()), 0);

    // Verify auditon(A_GETCOND), auditon(A_GETPOLICY), and disabled SYS_AUDIT never touch bsm.audit lock
    let b6 = snapshot_lock_stats();
    let rw_before = b6.rw_read_fast + b6.rw_read_contended + b6.rw_write_fast + b6.rw_write_contended;
    assert_eq!(
        bsm.handle_audit_syscall(
            &proc,
            SYS_AUDITON_CMD,
            &bsd_frame(SYS_AUDITON_CMD, A_GETCOND as u64, set_cond_va, 4, 0, 0, 0)
        ),
        Ok(0)
    );
    assert_eq!(
        bsm.handle_audit_syscall(
            &proc,
            SYS_AUDITON_CMD,
            &bsd_frame(SYS_AUDITON_CMD, A_GETPOLICY as u64, set_cond_va, 4, 0, 0, 0)
        ),
        Ok(0)
    );
    assert_eq!(
        bsm.handle_audit_syscall(
            &proc,
            SYS_AUDIT,
            &bsd_frame(SYS_AUDIT, set_cond_va, 4, 0, 0, 0, 0)
        ),
        Ok(0)
    );
    let b7 = snapshot_lock_stats();
    let rw_after = b7.rw_read_fast + b7.rw_read_contended + b7.rw_write_fast + b7.rw_write_contended;
    assert_eq!(rw_after, rw_before);
    assert_eq!(bsm.total_records_count(), 0);
}

#[test]
fn test_wave10_active_counter_transitions() {
    let es = EndpointSecSubsystem::new();
    es.set_subscription_mask(es_event_bit(ES_EVENT_TYPE_NOTIFY_FORK));
    es.set_path_rule(ES_EVENT_TYPE_AUTH_OPEN, ES_AUTH_RESULT_DENY, true, "/secret")
        .unwrap();
    assert_eq!(es.rule_count(), 1);
    assert!(es
        .evaluate_auth_event(ES_EVENT_TYPE_AUTH_OPEN, 20, 1, 501, "/secret/key")
        .is_err());
    assert_eq!(es.auth_cache_len(), 1);
    es.record_notify_fork(1, 20, 501);
    assert_eq!(es.es_event_ring_len(), 1);
    assert!(es.pop_event().is_some());
    assert_eq!(es.es_event_ring_len(), 0);
    es.clear_rules();
    assert_eq!(es.rule_count(), 0);
    assert_eq!(es.auth_cache_len(), 0);

    // ProcUuidPolicy add -> hit -> remove -> clear -> 0 entries
    let proc = make_root_proc(200);
    let uuid_pol = ProcUuidPolicySubsystem::new();
    let uuid_va = 0x10_0100u64;
    let uuid: [u8; UUID_BYTE_LEN] = [0xAA; UUID_BYTE_LEN];
    proc.task.vm.lock().write_user_bytes(uuid_va, &uuid).unwrap();
    assert_eq!(
        uuid_pol.handle_sys_proc_uuid_policy(
            &proc,
            &bsd_frame(
                452,
                PROC_UUID_POLICY_OPERATION_ADD as u64,
                uuid_va,
                UUID_BYTE_LEN as u64,
                PROC_UUID_NO_CELLULAR as u64,
                0,
                0
            )
        ),
        Ok(0)
    );
    assert_eq!(uuid_pol.active_entry_count(), 1);
    assert_eq!(
        uuid_pol.lookup_uuid_flags(&uuid).map(|(f, _)| f),
        Some(PROC_UUID_NO_CELLULAR)
    );
    assert_eq!(
        uuid_pol.handle_sys_proc_uuid_policy(
            &proc,
            &bsd_frame(
                452,
                PROC_UUID_POLICY_OPERATION_REMOVE as u64,
                uuid_va,
                UUID_BYTE_LEN as u64,
                PROC_UUID_POLICY_FLAGS_NONE as u64,
                0,
                0
            )
        ),
        Ok(0)
    );
    assert_eq!(uuid_pol.active_entry_count(), 0);
    assert_eq!(
        uuid_pol.handle_sys_proc_uuid_policy(
            &proc,
            &bsd_frame(452, PROC_UUID_POLICY_OPERATION_CLEAR as u64, 0, 0, 0, 0, 0)
        ),
        Ok(0)
    );

    // SfiPolicy apply -> fork -> remove -> returns to zero-lock default
    let sfi = SfiPolicySubsystem::new();
    assert!(sfi.apply_task_policy(300, TASK_CATEGORY_POLICY, &[TASK_BACKGROUND_APPLICATION]));
    assert_eq!(sfi.effective_qos_ceiling(300), THREAD_QOS_BACKGROUND);
    sfi.inherit_on_fork(300, 301);
    assert_eq!(sfi.effective_qos_ceiling(301), THREAD_QOS_BACKGROUND);
    sfi.remove_pid(300);
    sfi.remove_pid(301);
    assert_eq!(sfi.effective_qos_ceiling(300), THREAD_QOS_USER_INTERACTIVE);
    assert_eq!(sfi.effective_qos_ceiling(301), THREAD_QOS_USER_INTERACTIVE);
}

#[test]
fn test_wave10_eight_thread_barrier_concurrent_stress() {
    let es = Arc::new(EndpointSecSubsystem::new());
    let osr = Arc::new(OsReasonSubsystem::new());
    let uuid_pol = Arc::new(ProcUuidPolicySubsystem::new());
    let sfi = Arc::new(SfiPolicySubsystem::new());
    let mac = Arc::new(MacLabelSubsystem::new());
    let bsm = Arc::new(BsmAuditKauthSubsystem::new());

    es.set_subscription_mask(es_event_bit(ES_EVENT_TYPE_NOTIFY_FORK));
    es.set_path_rule(ES_EVENT_TYPE_AUTH_OPEN, ES_AUTH_RESULT_ALLOW, true, "/usr")
        .unwrap();

    let nthreads = 8usize;
    let barrier = Arc::new(Barrier::new(nthreads));
    let mut handles = Vec::with_capacity(nthreads);

    for tid in 0..nthreads {
        let es = Arc::clone(&es);
        let osr = Arc::clone(&osr);
        let uuid_pol = Arc::clone(&uuid_pol);
        let sfi = Arc::clone(&sfi);
        let mac = Arc::clone(&mac);
        let bsm = Arc::clone(&bsm);
        let bar = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            let pid = 1000 + tid as u32;
            let mut u = [0u8; UUID_BYTE_LEN];
            u[0] = (tid + 1) as u8;
            u[15] = (tid + 17) as u8;

            bar.wait();
            for iter in 0..64u32 {
                let _ = es.evaluate_auth_event(ES_EVENT_TYPE_AUTH_OPEN, pid, 1, 0, "/usr/bin/true");
                es.record_notify_fork(1, pid + iter, 0);
                let _ = es.pop_event();

                let _ = osr.ring_len();
                let _ = osr.last_record();

                uuid_pol.cache_uuid_entitlements(u, (iter as u64) + 1);
                let _ = uuid_pol.lookup_uuid_entitlements(&u);
                let _ = uuid_pol.lookup_uuid_flags(&u);

                let _ = sfi.apply_task_policy(
                    pid,
                    TASK_CATEGORY_POLICY,
                    &[TASK_BACKGROUND_APPLICATION],
                );
                let _ = sfi.effective_qos_ceiling(pid);
                let _ = sfi.classify_pid_sfi_class(pid);

                let _ = mac.lookup_proc_label(pid);
                let _ = mac.lookup_path_label("/usr/lib/dyld");
                mac.cleanup_pid(pid);

                bsm.inherit_on_fork(1, pid);
                let _ = bsm.audit_condition();
                bsm.cleanup_for_pid(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(es.es_auth_evals(), (nthreads * 64) as u64);
    assert_eq!(es.es_notify_events(), (nthreads * 64) as u64);
    assert_eq!(bsm.audit_condition(), AUC_AUDITING);
}
