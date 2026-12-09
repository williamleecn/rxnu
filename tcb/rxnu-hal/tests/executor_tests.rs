extern crate alloc;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use rxnu_hal::executor::*;

use core::sync::atomic::AtomicUsize;

#[test]
fn test_kernel_executor_cooperative_tasks() {
    let exec = KernelExecutor::new();
    let sum = Arc::new(AtomicUsize::new(0));

    for i in 1..=4usize {
        let s = Arc::clone(&sum);
        exec.spawn(async move {
            YieldOnce::new().await;
            s.fetch_add(i * 10, Ordering::SeqCst);
        });
    }

    let polls = exec.run_until_idle();
    assert_eq!(polls, 8);
    assert_eq!(exec.active_task_count(), 0);
    assert_eq!(sum.load(Ordering::SeqCst), 100);
}
