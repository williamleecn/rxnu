#![forbid(unsafe_code)]

//! Wave 8 Track 3 integration tests:
//! - Lock-free disabled `KdebugSubsystem` fast-path (`kdebug_trace64` / `kdebug_trace_string`),
//!   enabled ring recording, and `kdebug_typefilter` bitmap filtering.
//! - 16-shard 64B-aligned `GuardedFdSubsystem`, lock-free zero-guard fast-path, and
//!   8-thread concurrent `register_guard` / `change_guard_by_key` / violation rejection /
//!   `check_close_by_key` across 256 `(pid, fd)` pairs.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use core::mem::{align_of, size_of};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::guarded_fd::{FdGuardEntry, GuardedFdShard, GuardedFdSubsystem};
use rxnu_bsd::guarded_fd_consts::{
    guarded_fd_shard_index, GUARDED_FD_SHARD_COUNT, GUARD_CLOSE, GUARD_DUP, GUARD_WRITE,
    KGUARD_EXC_CLOSE, KGUARD_EXC_MISMATCH,
};
use rxnu_bsd::kdebug::{
    handle_kern_kdebug_sysctl, handle_sys_kdebug_trace64, handle_sys_kdebug_trace_string,
    handle_sys_kdebug_typefilter,
};
use rxnu_bsd::kdebug_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

#[test]
fn wave8_kdebug_lock_free_disabled_bypass_and_typefilter_ring() {
    let _mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new_with_ppid(8100, 1, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3800_0000, false, false, 65536, 0xFFF, VmProt::RW)
        .unwrap();

    // 1. Disabled fast-path: zero lock acquisitions, Ok(0), zero recorded events.
    assert!(!vfs.kdebug.is_enabled());
    let code_apps = kdbg_eventid(DBG_APPS, 2, 0x42);
    let code_bsd = kdbg_eventid(DBG_BSD, DBG_BSD_PROC, 0x11);
    for i in 0..1024u64 {
        assert_eq!(
            handle_sys_kdebug_trace64(&proc, 10, code_apps, i, i + 1, i + 2, i + 3),
            Ok(0)
        );
    }
    // `kdebug_trace_string` validates (0, 0) -> Einval even when disabled.
    assert_eq!(
        handle_sys_kdebug_trace_string(&proc, 10, code_apps, 0, 0),
        Err(Errno::Einval)
    );
    let str_va = va + 0x100;
    proc.task
        .vm
        .lock()
        .write_user_bytes(str_va, b"WAVE8_DISABLED\0")
        .unwrap();
    assert_eq!(
        handle_sys_kdebug_trace_string(&proc, 10, code_apps, 0, str_va),
        Ok(0)
    );
    assert_eq!(vfs.kdebug.events_recorded(), 0);
    assert_eq!(vfs.kdebug.ring_len(), 0);

    // 2. `#177 kdebug_typefilter` maps 8192B bitmap initialized to 0xFF.
    assert_eq!(handle_sys_kdebug_typefilter(&proc, va, va + 8), Ok(0));
    let tf_sz = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va + 8, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(tf_sz, KDBG_TYPEFILTER_BITMAP_SIZE as u64);
    assert!(vfs.kdebug.is_typefilter_allowed(code_apps));
    assert!(vfs.kdebug.is_typefilter_allowed(code_bsd));

    // 3. Configure typefilter allowing ONLY DBG_APPS subclass 2, then enable via KERN_KDENABLE(1).
    let mut bmp = vec![0u8; KDBG_TYPEFILTER_BITMAP_SIZE];
    let csc_apps = ((code_apps >> 16) & 0xFFFF) as usize;
    bmp[csc_apps >> 3] |= 1 << (csc_apps & 7);
    let bmp_va = va + 0x2000;
    proc.task.vm.lock().write_user_bytes(bmp_va, &bmp).unwrap();
    assert_eq!(
        handle_kern_kdebug_sysctl(
            &proc,
            &[1, KERN_KDEBUG, KERN_KDSET_TYPEFILTER],
            0,
            0,
            bmp_va,
            KDBG_TYPEFILTER_BITMAP_SIZE,
        ),
        Ok(0)
    );
    assert!(vfs.kdebug.is_typefilter_allowed(code_apps));
    assert!(!vfs.kdebug.is_typefilter_allowed(code_bsd));

    assert_eq!(
        handle_kern_kdebug_sysctl(&proc, &[1, KERN_KDEBUG, KERN_KDENABLE, 1], 0, 0, 0, 0),
        Ok(0)
    );
    assert!(vfs.kdebug.is_enabled());

    assert_eq!(
        handle_sys_kdebug_trace64(&proc, 10, code_apps, 0x11, 0x22, 0x33, 0x44),
        Ok(0)
    );
    // Filtered out by typefilter.
    assert_eq!(
        handle_sys_kdebug_trace64(&proc, 10, code_bsd, 0x55, 0x66, 0x77, 0x88),
        Ok(0)
    );
    assert_eq!(vfs.kdebug.events_recorded(), 1);
    assert_eq!(vfs.kdebug.ring_len(), 1);

    // 4. Disable via KERN_KDENABLE(0) restores lock-free bypass immediately.
    assert_eq!(
        handle_kern_kdebug_sysctl(&proc, &[1, KERN_KDEBUG, KERN_KDENABLE, 0], 0, 0, 0, 0),
        Ok(0)
    );
    assert!(!vfs.kdebug.is_enabled());
    assert_eq!(
        handle_sys_kdebug_trace64(&proc, 10, code_apps, 0x99, 0, 0, 0),
        Ok(0)
    );
    assert_eq!(vfs.kdebug.events_recorded(), 1);

    // 5. KERN_KDREMOVE clears ring and resets typefilter.
    assert_eq!(
        handle_kern_kdebug_sysctl(&proc, &[1, KERN_KDEBUG, KERN_KDREMOVE], 0, 0, 0, 0),
        Ok(0)
    );
    assert_eq!(vfs.kdebug.ring_len(), 0);
    assert!(vfs.kdebug.is_typefilter_allowed(code_bsd));
}

#[test]
fn wave8_guarded_fd_64b_shards_zero_guard_fast_path_and_8_thread_concurrency() {
    assert_eq!(GUARDED_FD_SHARD_COUNT, 16);
    assert_eq!(align_of::<GuardedFdShard>(), 64);
    assert_eq!(size_of::<GuardedFdShard>() % 64, 0);

    // Verify SplitMix64 spreads 256 (pid, fd) keys across all 16 shards.
    let mut bucket_hits = [0usize; GUARDED_FD_SHARD_COUNT];
    for idx in 0..256usize {
        let pid = 1000 + (idx as u32) / 16;
        let fd = 3 + ((idx as i32) % 16);
        bucket_hits[guarded_fd_shard_index(pid, fd)] += 1;
    }
    for (s, hits) in bucket_hits.iter().enumerate() {
        assert!(*hits > 0, "shard {} received 0 keys", s);
    }

    let gfd = Arc::new(GuardedFdSubsystem::new());

    // Zero-guard fast-path returns Ok(()) / None / Err(Einval) without touching any shard lock.
    assert_eq!(gfd.active_guard_count(), 0);
    assert_eq!(gfd.lookup_guard(1000, 5), None);
    assert_eq!(gfd.check_close_by_key(1000, 5, None), Ok(()));
    assert_eq!(gfd.check_close_by_key(1000, 5, Some(0xABCD)), Err(Errno::Einval));

    // 8 threads x 32 (pid, fd) pairs = 256 distinct guarded descriptors.
    let mut handles = vec![];
    for t in 0..8usize {
        let sub = Arc::clone(&gfd);
        handles.push(thread::spawn(move || {
            for k in 0..32usize {
                let id = t * 32 + k;
                let pid = 2000 + (id as u32);
                let fd = 10 + (k as i32);
                let g1 = 0x1000_0000_0000_0000u64 | (id as u64 + 1);
                let g2 = 0x2000_0000_0000_0000u64 | (id as u64 + 1);
                let f1 = GUARD_CLOSE | GUARD_DUP;
                let f2 = GUARD_CLOSE | GUARD_WRITE;

                assert_eq!(sub.register_guard(pid, fd, g1, f1), Ok(()));
                assert_eq!(
                    sub.lookup_guard(pid, fd),
                    Some(FdGuardEntry {
                        guard_id: g1,
                        guard_flags: f1,
                    })
                );

                // Unguarded close must fail with EPERM (`KGUARD_EXC_CLOSE`).
                assert_eq!(sub.check_close_by_key(pid, fd, None), Err(Errno::Eperm));
                // Mismatched guard must fail with EPERM (`KGUARD_EXC_MISMATCH`).
                assert_eq!(
                    sub.check_close_by_key(pid, fd, Some(g2)),
                    Err(Errno::Eperm)
                );

                // Rotate guard (`change_fdguard_np`).
                assert_eq!(sub.change_guard_by_key(pid, fd, g1, f1, g2, f2), Ok(()));
                assert_eq!(
                    sub.check_close_by_key(pid, fd, Some(g1)),
                    Err(Errno::Eperm)
                );
                assert_eq!(sub.check_close_by_key(pid, fd, Some(g2)), Ok(()));
                assert_eq!(sub.lookup_guard(pid, fd), None);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(gfd.active_guard_count(), 0);
    assert_eq!(gfd.guarded_opens(), 256);
    assert_eq!(gfd.guard_changes(), 256);
    assert_eq!(gfd.guarded_closes(), 256);
    assert_eq!(gfd.total_violations(), 256 * 3);
    let last = gfd.last_violation().expect("expected violation event");
    assert!((last.flavor & (KGUARD_EXC_CLOSE | KGUARD_EXC_MISMATCH)) != 0);
}
