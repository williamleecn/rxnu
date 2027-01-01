#![forbid(unsafe_code)]

//! Wave 10 Track 3 Integration Tests:
//! Lock-Free Zero-Active `on_process_exit` & `IrqRwLock` Fast-Paths across
//! Phases 21-23's 8 exit-hooked subsystems:
//! 1. `SysvSemSubsystem`
//! 2. `VmPressureInheritSubsystem`
//! 3. `PidFreezeUexcSubsystem`
//! 4. `AcctCoprocSubsystem`
//! 5. `VmMadviseMincoreSubsystem`
//! 6. `AdjtimeSigsuspendSubsystem`
//! 7. `IoPolicySysSubsystem`
//! 8. `MountPrivexecSubsystem`

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::acct_coproc::AcctCoprocSubsystem;
use rxnu_bsd::adjtime_sigsuspend::{AdjtimeSigsuspendSubsystem, User64TimezoneWire};
use rxnu_bsd::iopolicysys::{
    IoPolParamWire, IoPolicySysSubsystem, IOPOL_CMD_GET, IOPOL_CMD_SET, IOPOL_DEFAULT,
    IOPOL_SCOPE_DARWIN_BG, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE, IOPOL_TYPE_DISK,
    PROC_POLICY_ACTION_ENABLE, PROC_POLICY_ACTION_GET, PROC_POLICY_SCOPE_PROCESS,
};
use rxnu_bsd::mount_privexec::{MountPrivexecSubsystem, ObjcBpAssistCfgWire};
use rxnu_bsd::pid_freeze_uexc::{PidFreezeState, PidFreezeUexcSubsystem};
use rxnu_bsd::sysv_sem::{SemOpDesc, SysvSemSubsystem, IPC_CREAT, IPC_PRIVATE, SEM_UNDO};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_madvise_mincore::{VmMadviseMincoreSubsystem, MADV_FREE_REUSABLE};
use rxnu_bsd::vm_pressure_inherit::{
    VmInheritPolicy, VmPressureInheritSubsystem, MCL_CURRENT, VM_INHERIT_NONE,
};
use rxnu_hal::sync::snapshot_lock_stats;

fn total_rw_and_spin() -> (u64, u64, u64) {
    let s = snapshot_lock_stats();
    let reads = s.rw_read_fast + s.rw_read_contended;
    let writes = s.rw_write_fast + s.rw_write_contended;
    let spins = s.spin_fast + s.spin_contended;
    (reads, writes, spins)
}

#[derive(Clone, Copy)]
struct StatsDelta {
    reads: u64,
    writes: u64,
    spins: u64,
}

fn measure<F: FnOnce()>(f: F) -> StatsDelta {
    let before = total_rw_and_spin();
    f();
    let after = total_rw_and_spin();
    StatsDelta {
        reads: after.0.saturating_sub(before.0),
        writes: after.1.saturating_sub(before.1),
        spins: after.2.saturating_sub(before.2),
    }
}

#[test]
fn zero_lock_exit_fastpath_when_all_8_subsystems_empty() {
    let sysv_sem = SysvSemSubsystem::new();
    let vm_pi = VmPressureInheritSubsystem::new();
    let freeze = PidFreezeUexcSubsystem::new();
    let acct = AcctCoprocSubsystem::new();
    let madv = VmMadviseMincoreSubsystem::new();
    let adj = AdjtimeSigsuspendSubsystem::new();
    let iopol = IoPolicySysSubsystem::new();
    let mount = MountPrivexecSubsystem::new();
    let vfs = RamFs::new(false);

    // Warm up any one-time initialization before measuring.
    let _ = snapshot_lock_stats();

    let d_sem = measure(|| {
        assert_eq!(sysv_sem.on_process_exit(101), 0);
    });
    assert_eq!((d_sem.reads, d_sem.writes, d_sem.spins), (0, 0, 0), "SysvSem");

    let d_vmpi = measure(|| {
        vm_pi.on_process_exit(101);
        assert_eq!(vm_pi.query_region_policy(101, 0x1_0000), VmInheritPolicy::Copy);
        assert!(vm_pi.lookup_mlockall_entry(101).is_none());
    });
    assert_eq!((d_vmpi.reads, d_vmpi.writes, d_vmpi.spins), (0, 0, 0), "VmPressureInherit");

    let d_frz = measure(|| {
        freeze.on_process_exit(101);
        assert!(freeze.query_uexc(101).is_none());
        assert_eq!(freeze.query_pid_state(101), (PidFreezeState::Awake, 0));
    });
    assert_eq!((d_frz.reads, d_frz.writes, d_frz.spins), (0, 0, 0), "PidFreezeUexc");

    let d_acct = measure(|| {
        acct.on_process_exit(&vfs, 101, 501, 0);
        assert!(!acct.is_acct_active());
        assert_eq!(acct.coproc_regs_count(), 0);
        assert!(acct.active_acct_path().is_none());
    });
    assert_eq!((d_acct.reads, d_acct.writes, d_acct.spins), (0, 0, 0), "AcctCoproc");

    let d_madv = measure(|| {
        madv.on_process_exit(101);
        assert!(!madv.is_page_locked(101, 0x1_0000));
        assert!(!madv.is_page_reusable(101, 0x1_0000));
        assert!(madv.lookup_page_state(101, 0x1_0000).is_none());
    });
    assert_eq!((d_madv.reads, d_madv.writes, d_madv.spins), (0, 0, 0), "VmMadviseMincore");

    let d_adj = measure(|| {
        adj.on_process_exit(101);
        assert!(adj.last_sigsuspend_record(101).is_none());
    });
    assert_eq!((d_adj.reads, d_adj.writes, d_adj.spins), (0, 0, 0), "AdjtimeSigsuspend");

    let d_iopol = measure(|| {
        iopol.on_process_exit(101);
        let p_proc = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
        assert_eq!(
            iopol.iopolicysys_raw(101, 1, IOPOL_CMD_GET, p_proc).unwrap(),
            IOPOL_DEFAULT
        );
        let p_bg = IoPolParamWire::new(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK, 0);
        assert_eq!(
            iopol.iopolicysys_raw(101, 1, IOPOL_CMD_GET, p_bg).unwrap(),
            IOPOL_THROTTLE
        );
        assert_eq!(
            iopol
                .process_policy_raw(0, 101, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_GET, 1, 0, 101)
                .unwrap(),
            0
        );
    });
    assert_eq!((d_iopol.reads, d_iopol.writes, d_iopol.spins), (0, 0, 0), "IoPolicySys");

    let d_mnt = measure(|| {
        mount.on_process_exit(101);
        assert_eq!(mount.get_privexec(101), 0);
        assert!(mount.get_objc_bp_assist_cfg(101).is_none());
    });
    assert_eq!((d_mnt.reads, d_mnt.writes, d_mnt.spins), (0, 0, 0), "MountPrivexec");
}

#[test]
fn unrelated_exit_skips_write_lock_and_active_transitions_0_n_0() {
    let active_pid = 200u32;
    let unrelated_pid = 999u32;

    // 1. SysvSemSubsystem
    let sysv_sem = SysvSemSubsystem::new();
    let semid = sysv_sem.semget_raw(0, 0, IPC_PRIVATE, 1, IPC_CREAT | 0o666).unwrap();
    let op = SemOpDesc { sem_num: 0, sem_op: 2, sem_flg: SEM_UNDO as i16 };
    sysv_sem.semop_raw(active_pid, 0, 0, semid, &[op], 1000).unwrap();
    let d_unrel = measure(|| assert_eq!(sysv_sem.on_process_exit(unrelated_pid), 0));
    assert_eq!(d_unrel.writes, 0, "SysvSem unrelated write lock");
    assert_eq!(sysv_sem.on_process_exit(active_pid), 1);
    let d_after = measure(|| assert_eq!(sysv_sem.on_process_exit(unrelated_pid), 0));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 2. VmPressureInheritSubsystem
    let vm_pi = VmPressureInheritSubsystem::new();
    vm_pi.minherit_raw(active_pid, 0x1_0000, 0x1000, VM_INHERIT_NONE).unwrap();
    vm_pi.mlockall_raw(active_pid, MCL_CURRENT, 4, 64).unwrap();
    let d_unrel = measure(|| vm_pi.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "VmPressureInherit unrelated write lock");
    vm_pi.on_process_exit(active_pid);
    assert_eq!(vm_pi.mlockall_procs_count(), 0);
    let d_after = measure(|| vm_pi.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 3. PidFreezeUexcSubsystem
    let freeze = PidFreezeUexcSubsystem::new();
    freeze.register_uexc_raw(active_pid, 0x1_0000_0000, 0x1_0000_4000).unwrap();
    freeze.pid_suspend_raw(0, active_pid as i32).unwrap();
    let d_unrel = measure(|| freeze.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "PidFreezeUexc unrelated write lock");
    freeze.on_process_exit(active_pid);
    let d_after = measure(|| freeze.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 4. AcctCoprocSubsystem
    let acct = AcctCoprocSubsystem::new();
    let vfs = RamFs::new(false);
    acct.enable_acct_raw(0, Some("/tmp/acct.log")).unwrap();
    assert!(acct.is_acct_active());
    let d_on = measure(|| acct.on_process_exit(&vfs, active_pid, 0, 0));
    assert!(d_on.reads > 0, "AcctCoproc should read acct_path when enabled");
    acct.enable_acct_raw(0, None).unwrap();
    assert!(!acct.is_acct_active());
    let d_off = measure(|| acct.on_process_exit(&vfs, unrelated_pid, 0, 0));
    assert_eq!((d_off.reads, d_off.writes, d_off.spins), (0, 0, 0));

    // 5. VmMadviseMincoreSubsystem
    let madv = VmMadviseMincoreSubsystem::new();
    madv.madvise_raw(active_pid, 0x2_0000, 0x1000, MADV_FREE_REUSABLE).unwrap();
    let d_unrel = measure(|| madv.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "VmMadviseMincore unrelated write lock");
    madv.on_process_exit(active_pid);
    let d_after = measure(|| madv.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 6. AdjtimeSigsuspendSubsystem
    let adj = AdjtimeSigsuspendSubsystem::new();
    adj.settimeofday_raw(0, None, Some(User64TimezoneWire::new(0, 0)), 0).unwrap();
    let _ = adj.evaluate_sigsuspend_raw(active_pid, 0, 0, 0);
    let d_unrel = measure(|| adj.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "AdjtimeSigsuspend unrelated write lock");
    assert_eq!(adj.wall_offset_us(), 0);
    assert_eq!(adj.pending_slew_us(100), 0);
    adj.on_process_exit(active_pid);
    let d_after = measure(|| adj.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 7. IoPolicySysSubsystem
    let iopol = IoPolicySysSubsystem::new();
    let param = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    iopol.iopolicysys_raw(active_pid, 1, IOPOL_CMD_SET, param).unwrap();
    iopol
        .process_policy_raw(0, active_pid, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_ENABLE, 1, 0, active_pid)
        .unwrap();
    let d_unrel = measure(|| iopol.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "IoPolicySys unrelated write lock");
    iopol.on_process_exit(active_pid);
    let d_after = measure(|| iopol.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));

    // 8. MountPrivexecSubsystem
    let mount = MountPrivexecSubsystem::new();
    mount.setprivexec_raw(active_pid, 1);
    let cfg = ObjcBpAssistCfgWire {
        version: 1,
        flags: 0,
        isa_mask: 0xffff_ffff_fff8,
        bp_table_va: 0x1_0000_0000,
    };
    mount.configure_objc_bp_assist_raw(active_pid, cfg).unwrap();
    let d_unrel = measure(|| mount.on_process_exit(unrelated_pid));
    assert_eq!(d_unrel.writes, 0, "MountPrivexec unrelated write lock");
    mount.on_process_exit(active_pid);
    let d_after = measure(|| mount.on_process_exit(unrelated_pid));
    assert_eq!((d_after.reads, d_after.writes, d_after.spins), (0, 0, 0));
}

#[test]
fn concurrent_8_thread_barrier_stress_all_8_subsystems() {
    let sysv_sem = Arc::new(SysvSemSubsystem::new());
    let vm_pi = Arc::new(VmPressureInheritSubsystem::new());
    let freeze = Arc::new(PidFreezeUexcSubsystem::new());
    let acct = Arc::new(AcctCoprocSubsystem::new());
    let madv = Arc::new(VmMadviseMincoreSubsystem::new());
    let adj = Arc::new(AdjtimeSigsuspendSubsystem::new());
    let iopol = Arc::new(IoPolicySysSubsystem::new());
    let mount = Arc::new(MountPrivexecSubsystem::new());
    let vfs = RamFs::new(false);
    let barrier = Arc::new(Barrier::new(8));

    let semid = sysv_sem.semget_raw(0, 0, IPC_PRIVATE, 1, IPC_CREAT | 0o666).unwrap();

    let mut handles = Vec::new();
    for t in 0..8u32 {
        let s = Arc::clone(&sysv_sem);
        let vp = Arc::clone(&vm_pi);
        let f = Arc::clone(&freeze);
        let a = Arc::clone(&acct);
        let m = Arc::clone(&madv);
        let ad = Arc::clone(&adj);
        let io = Arc::clone(&iopol);
        let mn = Arc::clone(&mount);
        let v = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            let pid = 1000 + t;
            b.wait();
            for iter in 0..20u32 {
                let p = pid + iter * 10;
                let op = SemOpDesc { sem_num: 0, sem_op: 1, sem_flg: SEM_UNDO as i16 };
                let _ = s.semop_raw(p, 0, 0, semid, &[op], 1000 + iter as u64);
                let _ = vp.minherit_raw(p, 0x1_0000, 0x1000, VM_INHERIT_NONE);
                let _ = vp.mlockall_raw(p, MCL_CURRENT, 2, 64);
                let _ = f.register_uexc_raw(p, 0x1_0000_0000, 0x1_0000_4000);
                let _ = f.pid_suspend_raw(0, p as i32);
                a.on_process_exit(&v, p, 501, 0);
                let _ = m.madvise_raw(p, 0x2_0000, 0x1000, MADV_FREE_REUSABLE);
                let _ = ad.evaluate_sigsuspend_raw(p, 0, 0, 0);
                let param = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
                let _ = io.iopolicysys_raw(p, 1, IOPOL_CMD_SET, param);
                let _ = mn.setprivexec_raw(p, 1);

                // Exit active PID and unrelated PID
                let _ = s.on_process_exit(p);
                let _ = s.on_process_exit(p + 50_000);
                vp.on_process_exit(p);
                vp.on_process_exit(p + 50_000);
                f.on_process_exit(p);
                f.on_process_exit(p + 50_000);
                m.on_process_exit(p);
                m.on_process_exit(p + 50_000);
                ad.on_process_exit(p);
                ad.on_process_exit(p + 50_000);
                io.on_process_exit(p);
                io.on_process_exit(p + 50_000);
                mn.on_process_exit(p);
                mn.on_process_exit(p + 50_000);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // After all 8 threads exit all registered PIDs, every subsystem must be back at 0 locks.
    let d_final = measure(|| {
        assert_eq!(sysv_sem.on_process_exit(77777), 0);
        vm_pi.on_process_exit(77777);
        freeze.on_process_exit(77777);
        acct.on_process_exit(&vfs, 77777, 0, 0);
        madv.on_process_exit(77777);
        adj.on_process_exit(77777);
        iopol.on_process_exit(77777);
        mount.on_process_exit(77777);
    });
    assert_eq!(
        (d_final.reads, d_final.writes, d_final.spins),
        (0, 0, 0),
        "All 8 subsystems must return to 0 active entries after concurrent stress"
    );
}
