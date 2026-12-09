extern crate alloc;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::*;

use core::sync::atomic::AtomicU32;

struct DropCounter<'a>(&'a AtomicU32, u64);
impl Drop for DropCounter<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn test_revocable_lifecycle() {
    let drops = AtomicU32::new(0);
    let rev = Revocable::new(DropCounter(&drops, 0xCAFE_BABE));
    {
        let g1 = rev.try_access().expect("should access before revoke");
        let g2 = rev.try_access().expect("concurrent reader allowed");
        assert_eq!(g1.1, 0xCAFE_BABE);
        assert_eq!(g2.1, 0xCAFE_BABE);
    }
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(rev.revoke());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(!rev.revoke());
    assert!(rev.try_access().is_none());
}

#[test]
fn test_sleep_mutex_contention_and_waitqueue_wakeup() {
    use rxnu_hal::executor::KernelExecutor;
    use alloc::sync::Arc;

    let mtx = Arc::new(SleepMutex::new(10u64));
    let held = mtx.try_lock().expect("initial lock succeeds");
    assert!(mtx.try_lock().is_none(), "second try_lock must contend");

    let exec = KernelExecutor::new();
    let m2 = Arc::clone(&mtx);
    exec.spawn(async move {
        let mut g = m2.lock_async().await;
        *g += 32;
    });

    // First poll while `held` is still alive -> records contention and suspends on WaitQueue!
    exec.run_until_idle();
    assert_eq!(mtx.contention_count(), 1);

    // Dropping `held` wakes the waiter on `WaitQueue`!
    drop(held);
    exec.run_until_idle();
    assert_eq!(*mtx.try_lock().unwrap(), 42);
}
