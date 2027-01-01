//! Wave 10 Track 4 — External Host Integration Tests for Phase 24–26 Hubs
//! (10 remaining exit-hooked subsystems): lock-free zero-active `on_process_exit`,
//! zero-lock empty hot-path lookups, `.read()`-only unrelated PID exit skip,
//! `0 -> N -> 0` lifecycle cleanup, and 8-thread `Barrier` concurrent stress.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::darwin24_parity::Darwin24ParitySubsystem;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fileport_mknod::FileportMknodSubsystem;
use rxnu_bsd::iosurface_mig::IosurfaceMigSubsystem;
use rxnu_bsd::kqueue_gcd_v25::{
    EVFILT_USER_DARWIN, EV_ADD_FLAG, KeventIdQosWire, KqueueGcdV25Subsystem, NOTE_TRIGGER,
};
use rxnu_bsd::mac_exec_v23::MacExecV23Subsystem;
use rxnu_bsd::mach_policy_pset::{MachPolicyPsetSubsystem, TASK_CATEGORY_POLICY};
use rxnu_bsd::mach_vm_purgable::{
    MachVmPurgableSubsystem, VM_PURGABLE_NONVOLATILE, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE,
};
use rxnu_bsd::pthread_cwd_cancel::PthreadCwdCancelSubsystem;
use rxnu_bsd::thread_cred_ugid::ThreadCredUgidSubsystem;
use rxnu_bsd::thread_rt_workgroup::{THREAD_AFFINITY_POLICY, ThreadRtWorkgroupSubsystem};
use rxnu_hal::sync::snapshot_lock_stats;

#[inline]
fn total_locks_taken() -> (u64, u64) {
    let s = snapshot_lock_stats();
    let total_reads = s.rw_read_fast.saturating_add(s.rw_read_contended);
    let total_writes = s
        .rw_write_fast
        .saturating_add(s.rw_write_contended)
        .saturating_add(s.spin_fast)
        .saturating_add(s.spin_contended);
    (total_reads, total_writes)
}

#[test]
fn test_wave10_t4_zero_active_exit_and_lookups_take_zero_locks() {
    let fp = FileportMknodSubsystem::new();
    let tcu = ThreadCredUgidSubsystem::new();
    let pcc = PthreadCwdCancelSubsystem::new();
    let mac = MacExecV23Subsystem::new();
    let vmp = MachVmPurgableSubsystem::new();
    let mps = MachPolicyPsetSubsystem::new();
    let d24 = Darwin24ParitySubsystem::new();
    let ios = IosurfaceMigSubsystem::new();
    let trw = ThreadRtWorkgroupSubsystem::new();
    let kqg = KqueueGcdV25Subsystem::new();

    // Warm up per-CPU stat slots once before measuring deltas.
    let (r0, w0) = total_locks_taken();

    for pid in [100u32, 200, 300] {
        fp.on_process_exit(pid);
        tcu.on_process_exit(pid);
        tcu.on_thread_exit(pid, 1);
        pcc.on_process_exit(pid);
        mac.on_process_exit(pid);
        vmp.on_process_exit(pid);
        vmp.on_range_unmapped(pid, 0x1000, 0x4000);
        mps.on_process_exit(pid);
        d24.on_process_exit(pid);
        d24.clear_port_guard_raw(pid, 42);
        ios.on_process_exit(pid);
        trw.on_process_exit(pid);
        kqg.on_process_exit(pid);
    }

    // Zero-active hot lookups must also take 0 locks.
    assert_eq!(tcu.get_override(100, 1), None);
    assert_eq!(tcu.gettid_raw(100, 1), Err(Errno::Esrch));
    assert!(tcu.get_guid_groups_raw(100, 1, false).is_empty());
    assert!(!tcu.is_pid_tainted(100));
    assert_eq!(tcu.issetugid_raw(100), 0);

    assert_eq!(pcc.thread_cwd_override(100, 1), None);
    assert_eq!(pcc.effective_cwd(100, 1, "/tmp"), "/tmp");
    assert_eq!(pcc.chroot_jail_for_pid(100), None);
    assert!(!pcc.is_threadsignal_disabled(100, 1));

    assert_eq!(mac.mac_exec_label_for_pid(100), None);
    assert_eq!(vmp.lookup_region_state(100, 0x1000), VM_PURGABLE_NONVOLATILE);
    assert!(mps.get_task_policy_raw(100, TASK_CATEGORY_POLICY, false).unwrap() == vec![0]);
    assert_eq!(d24.guard_entry_for_port(100, 42), None);
    assert!(d24.check_port_destroy_or_move_raw(100, 42, true).is_ok());
    assert!(ios.inspect_surface(1).is_none());
    assert_eq!(trw.preferred_cpu_for_thread(100, 1), None);
    assert_eq!(trw.effective_band_for_thread(100, 1), None);
    assert!(!kqg.has_workloop(100, 9));

    let (r1, w1) = total_locks_taken();
    assert_eq!(r1 - r0, 0, "expected 0 rw reads on zero-active fast-paths");
    assert_eq!(w1 - w0, 0, "expected 0 rw writes / spinlocks on zero-active fast-paths");
}

#[test]
fn test_wave10_t4_unrelated_pid_exit_skips_write_lock_and_lifecycle_zero_n_zero() {
    let tcu = ThreadCredUgidSubsystem::new();
    let pcc = PthreadCwdCancelSubsystem::new();
    let mac = MacExecV23Subsystem::new();
    let vmp = MachVmPurgableSubsystem::new();
    let mps = MachPolicyPsetSubsystem::new();
    let d24 = Darwin24ParitySubsystem::new();
    let ios = IosurfaceMigSubsystem::new();
    let trw = ThreadRtWorkgroupSubsystem::new();
    let kqg = KqueueGcdV25Subsystem::new();

    // Populate owner PID 100 across all stateful subsystems.
    tcu.settid_raw(0, 100, 10, 501, 20).unwrap();
    tcu.set_guid_groups_raw(0, 100, 10, false, &[1u8; 16]).unwrap();
    tcu.mark_issetugid_tainted(100);
    assert_eq!(tcu.active_overrides_count(), 1);
    assert_eq!(tcu.tainted_pids_count(), 1);

    pcc.set_thread_cwd_raw(100, 10, "/var/tmp").unwrap();
    pcc.chroot_raw(0, 100, "/var").unwrap();
    pcc.disable_threadsignal_raw(100, 10, true);
    assert_eq!(pcc.active_thread_cwds_count(), 1);
    assert_eq!(pcc.active_chroots_count(), 1);

    mac.stage_mac_exec_label_raw(0, 100, "/bin/ls", "sb:default").unwrap();
    assert_eq!(mac.staged_labels_count(), 1);

    vmp.purgable_control_raw(0, 100, 0x10000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 4)
        .unwrap();
    assert_eq!(vmp.tracked_regions_count(), 1);

    mps.set_task_policy_raw(100, TASK_CATEGORY_POLICY, &[2]).unwrap();
    assert_eq!(mps.active_policies_count(), 1);

    d24.guard_port_raw(100, 55, 0xCAFE, true, true).unwrap();
    assert_eq!(d24.guarded_ports_count(), 1);

    let surf = ios.create_surface_raw(100, 16, 16, 4, 0x4247_5241).unwrap();
    assert_eq!(ios.active_surfaces_count(), 1);

    trw.set_thread_policy_raw(100, 10, THREAD_AFFINITY_POLICY, &[2])
        .unwrap();
    trw.create_workgroup_raw(100, 77, 1_000_000).unwrap();
    assert_eq!(trw.active_workgroups_count(), 1);

    let ke = KeventIdQosWire {
        ident: 7,
        filter: EVFILT_USER_DARWIN,
        flags: EV_ADD_FLAG,
        qos: 0,
        udata: 0,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    kqg.process_kevent_id_batch_raw(100, 99, &[ke], 0).unwrap();
    assert_eq!(kqg.active_workloops_count(), 1);

    // Unrelated PID 999 exit must only take shared `.read()` checks (0 write locks).
    let (r_before, w_before) = total_locks_taken();
    tcu.on_process_exit(999);
    pcc.on_process_exit(999);
    mac.on_process_exit(999);
    vmp.on_process_exit(999);
    mps.on_process_exit(999);
    d24.on_process_exit(999);
    ios.on_process_exit(999);
    trw.on_process_exit(999);
    kqg.on_process_exit(999);
    let (r_after, w_after) = total_locks_taken();
    assert!(r_after > r_before, "expected shared .read() checks for unrelated PID");
    assert_eq!(
        w_after - w_before,
        0,
        "unrelated PID exit must NOT acquire write locks"
    );

    // Now exit owner PID 100 -> every active counter returns cleanly to 0.
    tcu.on_process_exit(100);
    pcc.on_process_exit(100);
    mac.on_process_exit(100);
    vmp.on_process_exit(100);
    mps.on_process_exit(100);
    d24.on_process_exit(100);
    ios.on_process_exit(100);
    trw.on_process_exit(100);
    kqg.on_process_exit(100);

    assert_eq!(tcu.active_overrides_count(), 0);
    assert_eq!(tcu.tainted_pids_count(), 0);
    assert_eq!(pcc.active_thread_cwds_count(), 0);
    assert_eq!(pcc.active_chroots_count(), 0);
    assert_eq!(mac.staged_labels_count(), 0);
    assert_eq!(vmp.tracked_regions_count(), 0);
    assert_eq!(mps.active_policies_count(), 0);
    assert_eq!(d24.guarded_ports_count(), 0);
    assert_eq!(ios.active_surfaces_count(), 0);
    assert!(ios.inspect_surface(surf.surface_id).is_none());
    assert_eq!(trw.active_workgroups_count(), 0);
    assert_eq!(kqg.active_workloops_count(), 0);
}

#[test]
fn test_wave10_t4_concurrent_8_thread_barrier_stress() {
    let tcu = Arc::new(ThreadCredUgidSubsystem::new());
    let pcc = Arc::new(PthreadCwdCancelSubsystem::new());
    let d24 = Arc::new(Darwin24ParitySubsystem::new());
    let ios = Arc::new(IosurfaceMigSubsystem::new());
    let kqg = Arc::new(KqueueGcdV25Subsystem::new());

    let n_threads = 8;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);

    for tid in 0..n_threads {
        let pid = 1000 + tid as u32;
        let b = Arc::clone(&barrier);
        let tcu = Arc::clone(&tcu);
        let pcc = Arc::clone(&pcc);
        let d24 = Arc::clone(&d24);
        let ios = Arc::clone(&ios);
        let kqg = Arc::clone(&kqg);
        handles.push(thread::spawn(move || {
            b.wait();
            for iter in 0..25u64 {
                tcu.mark_issetugid_tainted(pid);
                assert!(tcu.is_pid_tainted(pid));
                tcu.settid_raw(0, pid, iter + 1, 501, 20).unwrap();
                assert_eq!(tcu.gettid_raw(pid, iter + 1), Ok((501, 20)));

                pcc.set_thread_cwd_raw(pid, iter + 1, "/tmp").unwrap();
                assert_eq!(pcc.thread_cwd_override(pid, iter + 1).as_deref(), Some("/tmp"));

                d24.guard_port_raw(pid, (iter as u32) + 10, 0xABCD, true, true)
                    .unwrap();
                let _ = ios.create_surface_raw(pid, 8, 8, 4, 0x4247_5241).unwrap();
                let ke = KeventIdQosWire {
                    ident: iter + 1,
                    filter: EVFILT_USER_DARWIN,
                    flags: EV_ADD_FLAG,
                    qos: 0,
                    udata: 0,
                    fflags: 0,
                    xflags: 0,
                    data: 0,
                    ext: [0; 4],
                };
                kqg.process_kevent_id_batch_raw(pid, iter + 1, &[ke], 0)
                    .unwrap();

                // Unrelated PID exit mixed with own exit.
                tcu.on_process_exit(pid + 5000);
                pcc.on_process_exit(pid + 5000);
                d24.on_process_exit(pid + 5000);
                ios.on_process_exit(pid + 5000);
                kqg.on_process_exit(pid + 5000);

                tcu.on_process_exit(pid);
                pcc.on_process_exit(pid);
                d24.on_process_exit(pid);
                ios.on_process_exit(pid);
                kqg.on_process_exit(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(tcu.active_overrides_count(), 0);
    assert_eq!(tcu.tainted_pids_count(), 0);
    assert_eq!(pcc.active_thread_cwds_count(), 0);
    assert_eq!(d24.guarded_ports_count(), 0);
    assert_eq!(ios.active_surfaces_count(), 0);
    assert_eq!(kqg.active_workloops_count(), 0);
}
