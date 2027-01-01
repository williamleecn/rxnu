//! Wave 11 Track 2 — External Host Integration Tests for `Phase20Hub` Subsystems
//! (`PosixAio`, `SysvMsgSendfile`, `VfsCloneUsrctl`, `HwWatchdog`, `RxnuCentennial`)
//! `IrqRwLock` Upgrade, `Drop`-Synced Counters/Flags, & Zero-Active Lock-Free Fast-Paths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::hw_watchdog::{
    HwWatchdogSubsystem, WDIOS_DISABLECARD, WDIOS_ENABLECARD, WDIOS_MAGICCLOSE,
    WDOG_MAGIC_CLOSE_BYTE,
};
use rxnu_bsd::posix_aio::{PosixAioSubsystem, AIOCB64_WIRE_LEN};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rxnu_centennial::{RxnuCentennialSubsystem, PTHREAD_START_CUSTOM};
use rxnu_bsd::sysv_msg_sendfile::{
    SysvMsgSendfileSubsystem, IPC_CREAT, IPC_RMID, IPC_STAT, MSQID_DS64_WIRE_LEN,
    SYS_MSGCTL_NUM, SYS_MSGGET_NUM, SYS_MSGRCV_NUM,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR, O_TRUNC};
use rxnu_bsd::vfs_clone_usrctl::{VfsCloneUsrctlSubsystem, AT_FDCWD_DARWIN};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;

fn total_rw_reads(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast.saturating_add(s.rw_read_contended)
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(total_rw_reads(s))
        .saturating_add(total_rw_writes(s))
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_lock_acqs(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0,
        "{label}: expected 0 lock acquisitions"
    );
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

fn make_test_proc(pid: u32, vfs: Arc<RamFs>) -> Arc<BsdProcess> {
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x2000_0000, true, false, 0x4000, 0, VmProt::RW)
        .expect("map user scratch");
    proc
}

fn encode_aiocb64_wire(fd: i32, offset: i64, buf_va: u64, nbytes: u64) -> [u8; AIOCB64_WIRE_LEN] {
    let mut b = [0u8; AIOCB64_WIRE_LEN];
    b[0..4].copy_from_slice(&fd.to_le_bytes());
    b[8..16].copy_from_slice(&offset.to_le_bytes());
    b[16..24].copy_from_slice(&buf_va.to_le_bytes());
    b[24..32].copy_from_slice(&nbytes.to_le_bytes());
    b
}

#[test]
fn test_wave11_t2_empty_and_unarmed_zero_lock_fastpaths() {
    let vfs = RamFs::new(false);
    let proc = make_test_proc(501, vfs);

    let aio = PosixAioSubsystem::new();
    let msg = SysvMsgSendfileSubsystem::new();
    let clone = VfsCloneUsrctlSubsystem::new();
    let wdog = HwWatchdogSubsystem::new();
    let cent = RxnuCentennialSubsystem::new();

    // PosixAioSubsystem: zero locks when active_slots == 0
    assert_zero_lock_acqs("aio active_slots_count", || {
        assert_eq!(aio.active_slots_count(), 0);
    });
    assert_zero_lock_acqs("aio remove_pid", || aio.remove_pid(501));
    assert_zero_lock_acqs("aio completed_count_for_fd", || {
        assert_eq!(aio.completed_count_for_fd(501, 3, 0), 0);
    });
    assert_zero_lock_acqs("aio handle_sys_aio_error empty", || {
        assert_eq!(
            aio.handle_sys_aio_error(&proc, &bsd_frame(317, 0x2000_0000, 0, 0, 0, 0, 0)),
            Err(Errno::Einval)
        );
    });
    assert_zero_lock_acqs("aio handle_sys_aio_return empty", || {
        assert_eq!(
            aio.handle_sys_aio_return(&proc, &bsd_frame(314, 0x2000_0000, 0, 0, 0, 0, 0)),
            Err(Errno::Einval)
        );
    });
    assert_zero_lock_acqs("aio telemetry_summary", || {
        assert!(aio.telemetry_summary().contains("active_slots=0"));
    });

    // SysvMsgSendfileSubsystem: zero locks when active_queues == 0
    assert_zero_lock_acqs("sysv active_msqs_count", || {
        assert_eq!(msg.active_msqs_count(), 0);
    });
    assert_zero_lock_acqs("sysv msgrcv empty", || {
        assert_eq!(
            msg.handle_sysv_msg_syscall(
                &proc,
                SYS_MSGRCV_NUM,
                &bsd_frame(SYS_MSGRCV_NUM, 100, 0x2000_0000, 16, 0, 0, 0)
            ),
            Err(Errno::Einval)
        );
    });
    assert_zero_lock_acqs("sysv msgctl IPC_STAT empty", || {
        assert_eq!(
            msg.handle_sysv_msg_syscall(
                &proc,
                SYS_MSGCTL_NUM,
                &bsd_frame(SYS_MSGCTL_NUM, 100, IPC_STAT as u64, 0x2000_0000, 0, 0, 0)
            ),
            Err(Errno::Einval)
        );
    });
    assert_zero_lock_acqs("sysv msgctl IPC_RMID empty", || {
        assert_eq!(
            msg.handle_sysv_msg_syscall(
                &proc,
                SYS_MSGCTL_NUM,
                &bsd_frame(SYS_MSGCTL_NUM, 100, IPC_RMID as u64, 0, 0, 0, 0)
            ),
            Err(Errno::Einval)
        );
    });
    assert_zero_lock_acqs("sysv telemetry_summary", || {
        assert!(msg.telemetry_summary().contains("active_msqs=0"));
    });

    // VfsCloneUsrctlSubsystem: zero locks when maps are empty
    assert_zero_lock_acqs("clone lookup_indexed_path empty", || {
        assert_eq!(clone.lookup_indexed_path(42), None);
    });
    assert_zero_lock_acqs("clone lookup_cloned_mac_label empty", || {
        assert_eq!(clone.lookup_cloned_mac_label("/tmp/missing"), None);
    });
    assert_zero_lock_acqs("clone telemetry_summary", || {
        assert!(clone.telemetry_summary().contains("clone_ops=0"));
    });

    // HwWatchdogSubsystem: zero locks on unarmed/attached atomic checks
    assert_zero_lock_acqs("watchdog is_armed", || {
        assert!(!wdog.is_armed());
    });
    assert_zero_lock_acqs("watchdog hw_attached", || {
        assert!(!wdog.hw_attached());
    });

    // RxnuCentennialSubsystem: zero locks when maps are empty
    assert_zero_lock_acqs("centennial active_threads_count", || {
        assert_eq!(cent.active_threads_count(), 0);
    });
    assert_zero_lock_acqs("centennial active_pivots_count", || {
        assert_eq!(cent.active_pivots_count(), 0);
    });
    assert_zero_lock_acqs("centennial lookup_thread empty", || {
        assert_eq!(cent.lookup_thread(501, 0x2000_1000), None);
    });
    assert_zero_lock_acqs("centennial lookup_pivot empty", || {
        assert_eq!(cent.lookup_pivot(501), None);
    });
    assert_zero_lock_acqs("centennial cleanup_on_exit empty", || {
        cent.cleanup_on_exit(501);
    });
    assert_zero_lock_acqs("centennial telemetry_summary", || {
        assert!(cent.telemetry_summary().contains("active_threads=0"));
    });
}

#[test]
fn test_wave11_t2_shared_read_locks_and_drop_synced_reap() {
    let vfs = RamFs::new(false);
    let proc = make_test_proc(601, Arc::clone(&vfs));
    let _ = vfs.mkdir("/tmp");
    let fd = proc
        .fds
        .lock()
        .open("/tmp/w11_aio.bin", O_CREAT | O_RDWR | O_TRUNC)
        .expect("open aio file");

    // 1. PosixAioSubsystem: populate -> shared read -> single-consume return -> zero-lock
    let aio = PosixAioSubsystem::new();
    let cb_va = 0x2000_0100u64;
    let buf_va = 0x2000_0200u64;
    let payload = b"rxnu-w11";
    let cb = encode_aiocb64_wire(fd, 0, buf_va, payload.len() as u64);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(cb_va, &cb).unwrap();
        vm.write_user_bytes(buf_va, payload).unwrap();
    }
    assert_eq!(
        aio.handle_sys_aio_write(&proc, &bsd_frame(319, cb_va, 0, 0, 0, 0, 0)),
        Ok(0)
    );
    assert_eq!(aio.active_slots_count(), 1);

    let b = snapshot_lock_stats();
    assert_eq!(
        aio.handle_sys_aio_error(&proc, &bsd_frame(317, cb_va, 0, 0, 0, 0, 0)),
        Ok(0)
    );
    assert_eq!(aio.completed_count_for_fd(proc.pid, fd, cb_va), 1);
    aio.remove_pid(9999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));

    assert_eq!(
        aio.handle_sys_aio_return(&proc, &bsd_frame(314, cb_va, 0, 0, 0, 0, 0)),
        Ok(payload.len() as i64)
    );
    assert_eq!(aio.active_slots_count(), 0);
    assert_zero_lock_acqs("aio post-return error", || {
        assert_eq!(
            aio.handle_sys_aio_error(&proc, &bsd_frame(317, cb_va, 0, 0, 0, 0, 0)),
            Err(Errno::Einval)
        );
    });

    // 2. SysvMsgSendfileSubsystem: create -> IPC_STAT shared read -> IPC_RMID -> zero-lock
    let msg = SysvMsgSendfileSubsystem::new();
    let msqid = msg
        .handle_sysv_msg_syscall(
            &proc,
            SYS_MSGGET_NUM,
            &bsd_frame(SYS_MSGGET_NUM, 0x1234, (IPC_CREAT | 0o600) as u64, 0, 0, 0, 0),
        )
        .expect("msgget") as i32;
    assert_eq!(msg.active_msqs_count(), 1);

    let stat_va = 0x2000_0400u64;
    let b = snapshot_lock_stats();
    assert_eq!(
        msg.handle_sysv_msg_syscall(
            &proc,
            SYS_MSGCTL_NUM,
            &bsd_frame(SYS_MSGCTL_NUM, msqid as u64, IPC_STAT as u64, stat_va, 0, 0, 0)
        ),
        Ok(0)
    );
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));
    let _ = MSQID_DS64_WIRE_LEN;

    assert_eq!(
        msg.handle_sysv_msg_syscall(
            &proc,
            SYS_MSGCTL_NUM,
            &bsd_frame(SYS_MSGCTL_NUM, msqid as u64, IPC_RMID as u64, 0, 0, 0, 0)
        ),
        Ok(0)
    );
    assert_eq!(msg.active_msqs_count(), 0);
    assert_zero_lock_acqs("sysv post-rmid IPC_STAT", || {
        assert_eq!(
            msg.handle_sysv_msg_syscall(
                &proc,
                SYS_MSGCTL_NUM,
                &bsd_frame(SYS_MSGCTL_NUM, msqid as u64, IPC_STAT as u64, stat_va, 0, 0, 0)
            ),
            Err(Errno::Einval)
        );
    });

    // 3. VfsCloneUsrctlSubsystem: clone populates objid_index -> shared read lookup
    let clone = VfsCloneUsrctlSubsystem::new();
    let src_va = 0x2000_0600u64;
    let dst_va = 0x2000_0700u64;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(src_va, b"/tmp/w11_aio.bin\0").unwrap();
        vm.write_user_bytes(dst_va, b"/tmp/w11_clone.bin\0").unwrap();
    }
    assert_eq!(
        clone.handle_sys_clonefileat(
            &proc,
            &bsd_frame(
                462,
                AT_FDCWD_DARWIN as u64,
                src_va,
                AT_FDCWD_DARWIN as u64,
                dst_va,
                0,
                0
            )
        ),
        Ok(0)
    );
    let ino = vfs.stat_path_ex("/tmp/w11_clone.bin", false).unwrap().ino;
    let b = snapshot_lock_stats();
    assert_eq!(
        clone.lookup_indexed_path(ino).as_deref(),
        Some("/tmp/w11_clone.bin")
    );
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));

    // 4. HwWatchdogSubsystem: arm -> info_wire shared read -> magic close disarm
    let wdog = HwWatchdogSubsystem::new();
    wdog.set_options(0, WDIOS_ENABLECARD).unwrap();
    assert_zero_lock_acqs("watchdog armed check", || assert!(wdog.is_armed()));
    let b = snapshot_lock_stats();
    let info = wdog.info_wire();
    let a = snapshot_lock_stats();
    assert_eq!(info.armed, 1);
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));
    assert_eq!(wdog.write_bytes(&[WDOG_MAGIC_CLOSE_BYTE]), Ok(1));
    assert!(!wdog.is_armed());
    wdog.set_options(0, WDIOS_DISABLECARD | WDIOS_MAGICCLOSE)
        .unwrap();
    assert!(!wdog.is_armed());

    // 5. RxnuCentennialSubsystem: spawn custom thread -> shared read lookup/miss cleanup -> reap
    let cent = RxnuCentennialSubsystem::new();
    let pth_va = 0x2000_2000u64;
    let created = cent
        .handle_sys_bsdthread_create(
            &proc,
            &bsd_frame(360, 0x1000_1000, 0x42, 0, pth_va, PTHREAD_START_CUSTOM as u64, 0),
        )
        .expect("bsdthread_create");
    assert_eq!(created as u64, pth_va);
    assert_eq!(cent.active_threads_count(), 1);

    let b = snapshot_lock_stats();
    assert!(cent.lookup_thread(proc.pid, pth_va).is_some());
    cent.cleanup_on_exit(9999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));

    cent.cleanup_on_exit(proc.pid);
    assert_eq!(cent.active_threads_count(), 0);
    assert_zero_lock_acqs("centennial post-reap cleanup", || {
        cent.cleanup_on_exit(proc.pid);
    });
}

#[test]
fn test_wave11_t2_8thread_barrier_concurrent_stress() {
    let aio = Arc::new(PosixAioSubsystem::new());
    let msg = Arc::new(SysvMsgSendfileSubsystem::new());
    let clone = Arc::new(VfsCloneUsrctlSubsystem::new());
    let wdog = Arc::new(HwWatchdogSubsystem::new());
    let cent = Arc::new(RxnuCentennialSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let aio = Arc::clone(&aio);
        let msg = Arc::clone(&msg);
        let clone = Arc::clone(&clone);
        let wdog = Arc::clone(&wdog);
        let cent = Arc::clone(&cent);
        let barrier = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..64u64 {
                aio.remove_pid(1000 + tid);
                let _ = aio.completed_count_for_fd(1000 + tid, 3, i);
                let _ = aio.active_slots_count();

                let _ = msg.active_msqs_count();
                let _ = msg.telemetry_summary();

                let _ = clone.lookup_indexed_path(i);
                let _ = clone.lookup_cloned_mac_label("/tmp/none");

                let _ = wdog.is_armed();
                let _ = wdog.hw_attached();
                let _ = wdog.info_wire();

                cent.cleanup_on_exit(2000 + tid);
                let _ = cent.lookup_thread(2000 + tid, 0x3000 + i);
                let _ = cent.lookup_pivot(2000 + tid);
            }
        }));
    }

    for h in handles {
        h.join().expect("stress thread panicked");
    }

    assert_eq!(aio.active_slots_count(), 0);
    assert_eq!(msg.active_msqs_count(), 0);
    assert_eq!(cent.active_threads_count(), 0);
    assert_eq!(cent.active_pivots_count(), 0);
}
