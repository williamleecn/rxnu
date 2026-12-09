#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{SmpRing3RunQueue, SmpThreadLaunch};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SavedRing3Context;

#[test]
fn test_m27_task_thread_decoupling_and_smp_ring3_work_stealing() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(700, 501, vfs, false);
    assert_eq!(proc.active_thread_count(), 1);

    let rq = SmpRing3RunQueue::new(4);
    for idx in 0..6u64 {
        let tid = ((proc.pid as u64) << 16) | (idx + 2);
        rq.enqueue(SmpThreadLaunch {
            proc: Arc::clone(&proc),
            tid,
            preferred_cpu: 0, // Enqueue all 6 worker threads on CPU 0 to test cross-core stealing!
            ctx: SavedRing3Context::new_entry(0x1000_0000 + idx * 16, 0x7FFF_0000, tid, 0),
        });
    }
    assert_eq!(proc.active_thread_count(), 7); // main thread + 6 worker threads

    // CPU 0 pops local front (`idx = 0`)
    let (t0, stole0) = rq.pop_local_or_steal(0).unwrap();
    assert!(!stole0);
    assert_eq!(t0.tid & 0xFFFF, 2);

    // CPUs 1, 2, 3 steal from CPU 0's tail (`idx = 5, 4, 3`)!
    let (t1, stole1) = rq.pop_local_or_steal(1).unwrap();
    let (t2, stole2) = rq.pop_local_or_steal(2).unwrap();
    let (t3, stole3) = rq.pop_local_or_steal(3).unwrap();
    assert!(stole1 && stole2 && stole3);
    assert_eq!(t1.tid & 0xFFFF, 7);
    assert_eq!(t2.tid & 0xFFFF, 6);
    assert_eq!(t3.tid & 0xFFFF, 5);
    assert_eq!(rq.work_steals(), 3);

    proc.terminate_thread(t1.tid);
    proc.terminate_thread(t2.tid);
    assert_eq!(proc.active_thread_count(), 5);
}
