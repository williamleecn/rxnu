#![forbid(unsafe_code)]

//! Wave 9 Track 6: `BsdProcess` Lock-Free `cthread_tls_base` & `IrqRwLock`
//! `pthread_reg` / `ctty_dev` / `shared_region` Hot Readers Integration Tests.

use rxnu_bsd::proc::{BsdProcess, PthreadRegistration};
use rxnu_bsd::vfs::RamFs;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn test_pthread_reg_lockfree_mirrors_sync_on_lock_and_write() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(100, 0, vfs, false);

    assert_eq!(proc.pthread_reg.wqthread_lockfree(), 0);
    assert_eq!(proc.pthread_reg.threadstart_lockfree(), 0);

    // 1. Legacy full struct assignment via `.lock()` must sync mirrors before unlock.
    *proc.pthread_reg.lock() = PthreadRegistration {
        threadstart: 0x7FF8_1000_1110,
        wqthread: 0x7FF8_1000_2220,
        pthsize: 0x2000,
        stack_addr_hint: 0x7000_0000_0000,
        targetconc_ptr: 0x6000_0000_0000,
        dispatchqueue_offset: 0xA0,
    };
    assert_eq!(proc.pthread_reg.threadstart_lockfree(), 0x7FF8_1000_1110);
    assert_eq!(proc.pthread_reg.wqthread_lockfree(), 0x7FF8_1000_2220);
    assert_eq!(proc.wqthread_rip_fast(), 0x7FF8_1000_2220);

    // 2. Legacy single-field mutation via `.lock().wqthread = ...` must sync mirror.
    proc.pthread_reg.lock().wqthread = 0x7FF8_2000_3330;
    assert_eq!(proc.pthread_reg.wqthread_lockfree(), 0x7FF8_2000_3330);
    assert_eq!(proc.pthread_reg.threadstart_lockfree(), 0x7FF8_1000_1110);

    // 3. Explicit `.write()` reset (same path as execve reset) zeroes mirrors.
    *proc.pthread_reg.write() = PthreadRegistration::default();
    assert_eq!(proc.pthread_reg.wqthread_lockfree(), 0);
    assert_eq!(proc.pthread_reg.threadstart_lockfree(), 0);
    assert_eq!(proc.pthread_reg.read().pthsize, 0);
}

#[test]
fn test_atomic_tls_base_and_readonly_lock_no_clobber() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(101, 0, vfs, false);

    assert_eq!(proc.cthread_tls_base.get(), 0);
    proc.cthread_tls_base.set(0x0000_6000_0010_0000);
    assert_eq!(proc.cthread_tls_base.get(), 0x0000_6000_0010_0000);
    assert_eq!(*proc.cthread_tls_base.lock(), 0x0000_6000_0010_0000);

    // Legacy read-only `.lock()` borrow must not clobber a concurrent `.set()` on drop.
    let ro_guard = proc.cthread_tls_base.lock();
    assert_eq!(*ro_guard, 0x0000_6000_0010_0000);
    proc.cthread_tls_base.set(0x0000_6000_0020_0000);
    drop(ro_guard);
    assert_eq!(proc.cthread_tls_base.get(), 0x0000_6000_0020_0000);

    // Legacy mutable `.lock()` write still updates the underlying atomic.
    *proc.cthread_tls_base.lock() = 0x0000_6000_0030_0000;
    assert_eq!(proc.cthread_tls_base.get(), 0x0000_6000_0030_0000);
    assert_eq!(
        proc.thread_user_gs_base(proc.main_tid()),
        Some(0x0000_6000_0030_0000)
    );
}

#[test]
fn test_exec_reset_and_fork_inherits_lockfree_tls_pthread_ctty_and_shared_region() {
    let vfs = RamFs::new(false);
    let parent = BsdProcess::spawn_new(110, 0, Arc::clone(&vfs), false);
    parent.cthread_tls_base.set(0x0000_7000_0100_0000);
    *parent.pthread_reg.lock() = PthreadRegistration {
        threadstart: 0x7FF8_AAAA_0001,
        wqthread: 0x7FF8_BBBB_0002,
        pthsize: 0x4000,
        stack_addr_hint: 0x7000_0001_0000,
        targetconc_ptr: 0,
        dispatchqueue_offset: 0x90,
    };
    *parent.ctty_dev.write() = Some(String::from("/dev/ttys001"));
    parent.shared_region.write().disallow_map_with_linking = true;

    // On bare-metal/frame-pool targets, verify full `fork_cow_child` inheritance & isolation.
    if let Ok(iso_parent) = BsdProcess::spawn_isolated_cr3(112, 0, vfs) {
        iso_parent.cthread_tls_base.set(0x0000_7000_0100_0000);
        *iso_parent.pthread_reg.lock() = *parent.pthread_reg.read();
        *iso_parent.ctty_dev.write() = parent.ctty_dev.read().clone();
        iso_parent.shared_region.write().disallow_map_with_linking = true;
        let child = iso_parent.fork_cow_child(113).expect("fork_cow_child");
        assert_eq!(child.cthread_tls_base.get(), 0x0000_7000_0100_0000);
        assert_eq!(child.pthread_reg.threadstart_lockfree(), 0x7FF8_AAAA_0001);
        assert_eq!(child.pthread_reg.wqthread_lockfree(), 0x7FF8_BBBB_0002);
        assert_eq!(child.wqthread_rip_fast(), 0x7FF8_BBBB_0002);
        assert_eq!(child.ctty_dev.read().as_deref(), Some("/dev/ttys001"));
        assert!(child.shared_region.read().disallow_map_with_linking);
        child.cthread_tls_base.set(0);
        *child.pthread_reg.write() = PthreadRegistration::default();
        assert_eq!(iso_parent.cthread_tls_base.get(), 0x0000_7000_0100_0000);
        assert_eq!(iso_parent.pthread_reg.wqthread_lockfree(), 0x7FF8_BBBB_0002);
    }

    // Verify execve-style reset clears lock-free TLS and pthread_reg mirrors cleanly.
    parent.cthread_tls_base.set(0);
    *parent.pthread_reg.write() = PthreadRegistration::default();
    parent.wqthread_rip_cached.store(0, std::sync::atomic::Ordering::Release);
    *parent.ctty_dev.write() = None;
    parent.shared_region.write().disallow_map_with_linking = false;

    assert_eq!(parent.cthread_tls_base.get(), 0);
    assert_eq!(parent.pthread_reg.wqthread_lockfree(), 0);
    assert_eq!(parent.pthread_reg.threadstart_lockfree(), 0);
    assert_eq!(parent.wqthread_rip_fast(), 0);
    assert!(parent.ctty_dev.read().is_none());
    assert!(!parent.shared_region.read().disallow_map_with_linking);
}

#[test]
fn test_rw_fields_concurrent_readers_and_8_thread_tls_wqthread_stress() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(120, 0, vfs, false);
    *proc.ctty_dev.write() = Some(String::from("/dev/ttys002"));

    // Hold two shared `.read()` guards simultaneously on the same thread (would deadlock on spinlock).
    let r1 = proc.ctty_dev.read();
    let r2 = proc.ctty_dev.read();
    assert_eq!(r1.as_deref(), r2.as_deref());
    drop(r2);
    drop(r1);

    let sr1 = proc.shared_region.read();
    let sr2 = proc.shared_region.read();
    assert_eq!(sr1.disallow_map_with_linking, sr2.disallow_map_with_linking);
    drop(sr2);
    drop(sr1);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u64 {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..500u64 {
                let tls_val = 0x0000_6000_0000_0000 | (tid << 20) | i;
                p.cthread_tls_base.set(tls_val);
                let _ = p.cthread_tls_base.get();

                if tid % 2 == 0 {
                    let wq = 0x7FF8_0000_0000 | (tid << 16) | i;
                    let ts = 0x7FF9_0000_0000 | (tid << 16) | i;
                    *p.pthread_reg.lock() = PthreadRegistration {
                        threadstart: ts,
                        wqthread: wq,
                        pthsize: 0x2000,
                        stack_addr_hint: 0,
                        targetconc_ptr: 0,
                        dispatchqueue_offset: 0xA0,
                    };
                } else {
                    let wq_lf = p.pthread_reg.wqthread_lockfree();
                    let ts_lf = p.pthread_reg.threadstart_lockfree();
                    assert!(wq_lf == 0 || (wq_lf & 0xFFFF_0000_0000) == 0x7FF8_0000_0000);
                    assert!(ts_lf == 0 || (ts_lf & 0xFFFF_0000_0000) == 0x7FF9_0000_0000);
                    let reg = *p.pthread_reg.read();
                    assert_eq!(reg.pthsize == 0 || reg.pthsize == 0x2000, true);
                    let _ = p.ctty_dev.read().as_deref();
                    let _ = p.shared_region.read().disallow_map_with_linking;
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let final_reg = *proc.pthread_reg.read();
    assert_eq!(proc.pthread_reg.wqthread_lockfree(), final_reg.wqthread);
    assert_eq!(
        proc.pthread_reg.threadstart_lockfree(),
        final_reg.threadstart
    );
    assert!(proc.cthread_tls_base.get() & 0xFFFF_0000_0000 == 0x0000_6000_0000_0000);
}
