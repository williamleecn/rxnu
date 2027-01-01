#![forbid(unsafe_code)]

//! Wave 10 Track 2 — Integration tests for `MachExceptionPtraceSubsystem` & `SysvShmSubsystem`
//! Drop-synced `IrqRwLock` upgrades and zero-lock `wait4()` / `execve()` / `exit()` fast-paths.

extern crate alloc;

use alloc::sync::Arc;
use rxnu_bsd::mach_exc::MachExceptionPtraceSubsystem;
use rxnu_bsd::mach_exc_consts::{PT_ATTACH, PT_DETACH, WUNTRACED_DARWIN};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::shared_region::SharedRegionTelemetry;
use rxnu_bsd::sysv_shm::{
    SysvShmSubsystem, IPC_CREAT, IPC_PRIVATE, IPC_RMID, IPC_STAT,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;
use std::sync::{Barrier, Mutex};
use std::thread;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn total_locks(s: LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
}

fn write_locks(s: LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

#[test]
fn wave10_track2_zero_lock_fast_paths_when_inactive() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let mach_exc = MachExceptionPtraceSubsystem::new();
    let sysv_shm = SysvShmSubsystem::new();
    let sr = SharedRegionTelemetry::new();

    assert_eq!(mach_exc.active_records_count(), 0);
    assert_eq!(mach_exc.active_traced_stops_count(), 0);
    assert_eq!(sysv_shm.active_segments_count(), 0);
    assert_eq!(sysv_shm.active_attachments_count(), 0);

    let before = snapshot_lock_stats();

    for pid in 100..164u32 {
        assert!(mach_exc
            .take_traced_stop_for_wait(&vfs, pid, -1, WUNTRACED_DARWIN, false)
            .is_none());
        mach_exc.cleanup_on_exit(pid);
        assert_eq!(mach_exc.proc_p_flags(pid), 0);
        assert!(mach_exc.uexc_handler(pid).is_none());
        mach_exc.inherit_on_fork(pid, pid + 1000);
        assert!(!mach_exc.has_live_tracee_for_tracer(&vfs, pid, -1));

        sysv_shm.cleanup_on_exec_or_exit(pid);
        sysv_shm.inherit_on_fork(pid, pid + 1000);
    }
    let summary = sysv_shm.format_combined_summary(&sr);
    assert!(summary.contains("shm_active=0 shm_attaches=0"));

    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after).saturating_sub(total_locks(before)),
        0,
        "inactive hotpaths must acquire 0 locks: before={before:?} after={after:?}"
    );
}

#[test]
fn wave10_track2_counter_transitions_and_unrelated_no_write_lock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let tracer = BsdProcess::spawn_new_with_ppid(500, 1, 0, Arc::clone(&vfs), false);
    let tracee = BsdProcess::spawn_new_with_ppid(501, 500, 0, Arc::clone(&vfs), false);
    let mach_exc = MachExceptionPtraceSubsystem::new();

    // 0 -> 1 record, 0 -> 1 stop
    assert_eq!(
        mach_exc.handle_ptrace(&vfs, &tracer, PT_ATTACH, 501, 0, 0),
        Ok(0)
    );
    assert_eq!(mach_exc.active_records_count(), 1);
    assert_eq!(mach_exc.active_traced_stops_count(), 1);

    // Unrelated exit must NOT take an exclusive write lock
    let w_before = write_locks(snapshot_lock_stats());
    mach_exc.cleanup_on_exit(999);
    assert!(mach_exc
        .take_traced_stop_for_wait(&vfs, 999, -1, WUNTRACED_DARWIN, false)
        .is_none());
    let w_after = write_locks(snapshot_lock_stats());
    assert_eq!(w_after - w_before, 0, "unrelated cleanup/wait took write lock");

    // Peek preserves stop count == 1
    let peeked = mach_exc
        .take_traced_stop_for_wait(&vfs, 500, 501, WUNTRACED_DARWIN, true)
        .expect("peeked stop");
    assert_eq!(peeked.pid, 501);
    assert_eq!(mach_exc.active_traced_stops_count(), 1);

    // Consume drops stop count to 0
    let taken = mach_exc
        .take_traced_stop_for_wait(&vfs, 500, 501, WUNTRACED_DARWIN, false)
        .expect("consumed stop");
    assert_eq!(taken.pid, 501);
    assert_eq!(mach_exc.active_traced_stops_count(), 0);
    assert_eq!(mach_exc.active_records_count(), 1);

    // Detach and exit drops records back to 0
    assert_eq!(
        mach_exc.handle_ptrace(&vfs, &tracer, PT_DETACH, 501, 0, 0),
        Ok(0)
    );
    mach_exc.cleanup_on_exit(tracee.pid);
    assert_eq!(mach_exc.active_records_count(), 0);
    assert_eq!(mach_exc.active_traced_stops_count(), 0);

    // SysV SHM: 0 -> 1 segment -> 1 attachment -> 2 attachments (fork) -> 0 attachments -> 0 segments
    let sysv_shm = SysvShmSubsystem::new();
    let p_a = BsdProcess::spawn_new_with_ppid(600, 1, 0, Arc::clone(&vfs), false);
    let stat_va = p_a
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3000_0000, false, false, 4096, 0xFFF, VmProt::RW)
        .unwrap();

    let shmid = sysv_shm.shmget(&p_a, IPC_PRIVATE, 4096, IPC_CREAT | 0o600).unwrap();
    assert_eq!(sysv_shm.active_segments_count(), 1);
    assert_eq!(sysv_shm.active_attachments_count(), 0);

    let va = sysv_shm.shmat(&p_a, shmid, 0, 0).unwrap();
    assert_eq!(sysv_shm.active_attachments_count(), 1);

    // Read-only IPC_STAT works without write lock
    let w_before = write_locks(snapshot_lock_stats());
    sysv_shm.shmctl(&p_a, shmid, IPC_STAT, stat_va).unwrap();
    sysv_shm.cleanup_on_exec_or_exit(999);
    let w_after = write_locks(snapshot_lock_stats());
    assert_eq!(w_after - w_before, 0, "IPC_STAT or unrelated cleanup took write lock");

    // Inherit on fork -> 2 attachments
    sysv_shm.inherit_on_fork(600, 601);
    assert_eq!(sysv_shm.active_attachments_count(), 2);

    // Mark IPC_RMID while attached (deferred reclaim)
    sysv_shm.shmctl(&p_a, shmid, IPC_RMID, 0).unwrap();
    assert_eq!(sysv_shm.active_segments_count(), 1);

    // Child exit -> 1 attachment
    sysv_shm.cleanup_on_exec_or_exit(601);
    assert_eq!(sysv_shm.active_attachments_count(), 1);
    assert_eq!(sysv_shm.active_segments_count(), 1);

    // Parent detach -> 0 attachments and deferred reclaim drops segments to 0
    sysv_shm.shmdt(&p_a, va).unwrap();
    assert_eq!(sysv_shm.active_attachments_count(), 0);
    assert_eq!(sysv_shm.active_segments_count(), 0);
}

#[test]
fn wave10_track2_eight_thread_barrier_concurrent_stress() {
    let vfs = RamFs::new(false);
    let mach_exc = Arc::new(MachExceptionPtraceSubsystem::new());
    let sysv_shm = Arc::new(SysvShmSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for idx in 0..8u32 {
        let vfs = Arc::clone(&vfs);
        let mach_exc = Arc::clone(&mach_exc);
        let sysv_shm = Arc::clone(&sysv_shm);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let tracer_pid = 800 + idx * 10;
            let tracee_pid = tracer_pid + 1;
            let tracer = BsdProcess::spawn_new_with_ppid(tracer_pid, 1, 0, Arc::clone(&vfs), false);
            let _tracee =
                BsdProcess::spawn_new_with_ppid(tracee_pid, tracer_pid, 0, Arc::clone(&vfs), false);
            let stat_va = tracer
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0x3100_0000, false, false, 4096, 0xFFF, VmProt::RW)
                .unwrap();

            barrier.wait();

            for _ in 0..16 {
                assert_eq!(
                    mach_exc.handle_ptrace(&vfs, &tracer, PT_ATTACH, tracee_pid as i32, 0, 0),
                    Ok(0)
                );
                let stop = mach_exc.take_traced_stop_for_wait(
                    &vfs,
                    tracer_pid,
                    tracee_pid as i32,
                    WUNTRACED_DARWIN,
                    false,
                );
                assert!(stop.is_some());
                mach_exc.cleanup_on_exit(tracee_pid + 5000);
                assert_eq!(
                    mach_exc.handle_ptrace(&vfs, &tracer, PT_DETACH, tracee_pid as i32, 0, 0),
                    Ok(0)
                );
                mach_exc.cleanup_on_exit(tracee_pid);

                let shmid = sysv_shm
                    .shmget(&tracer, IPC_PRIVATE, 4096, IPC_CREAT | 0o600)
                    .unwrap();
                let va = sysv_shm.shmat(&tracer, shmid, 0, 0).unwrap();
                sysv_shm.shmctl(&tracer, shmid, IPC_STAT, stat_va).unwrap();
                sysv_shm.shmctl(&tracer, shmid, IPC_RMID, 0).unwrap();
                sysv_shm.cleanup_on_exec_or_exit(tracer_pid + 5000);
                sysv_shm.shmdt(&tracer, va).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(mach_exc.active_records_count(), 0);
    assert_eq!(mach_exc.active_traced_stops_count(), 0);
    assert_eq!(sysv_shm.active_segments_count(), 0);
    assert_eq!(sysv_shm.active_attachments_count(), 0);
}
