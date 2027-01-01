#![forbid(unsafe_code)]

//! Wave 11 Track 10: 16-shard 64B-aligned `IrqRwLock` destroyed-semaphore table,
//! zero-waiter fast-paths on `MachSemaphore`, `MachNamedMemoryEntry` helpers, and
//! 16-shard `mk_timer` `armed`/`deadline_ns` shadow mirror.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use std::thread;

use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{
    armed_mk_timer_count, destroyed_sem_count, destroyed_sem_shard_addrs, has_any_armed_mk_timer,
    is_semaphore_destroyed, mk_timer_shadow_shard_addrs, mk_timer_shadow_state, IpcSpace,
    KernReturn, MachNamedMemoryEntry, MachSemaphore, NamedEntryBacking, DESTROYED_SEM_SHARDS,
    MK_TIMER_SHADOW_SHARDS,
};

#[test]
fn test_sem_and_mk_timer_shard_alignment_64b() {
    assert_eq!(DESTROYED_SEM_SHARDS, 16);
    assert_eq!(MK_TIMER_SHADOW_SHARDS, 16);
    for (i, addr) in destroyed_sem_shard_addrs().into_iter().enumerate() {
        assert_eq!(addr % 64, 0, "destroyed_sem shard {i} unaligned: {addr:#x}");
    }
    for (i, addr) in mk_timer_shadow_shard_addrs().into_iter().enumerate() {
        assert_eq!(addr % 64, 0, "mk_timer_shadow shard {i} unaligned: {addr:#x}");
    }
}

#[test]
fn test_semaphore_zero_waiter_fastpath_and_destroyed_rwlock() {
    let sem = MachSemaphore::new(0);
    assert!(!sem.has_waiters());
    assert_eq!(sem.waiter_count(), 0);

    // Zero-waiter fast-path returns false when no waiter is parked.
    assert_eq!(sem.increment_and_has_waiters(), Ok(false));
    assert_eq!(sem.current_count(), 1);
    assert_eq!(sem.try_acquire(), Ok(true));
    assert_eq!(sem.try_acquire(), Ok(false));

    sem.enter_wait();
    assert!(sem.has_waiters());
    assert_eq!(sem.waiter_count(), 1);
    assert_eq!(sem.increment_and_has_waiters(), Ok(true));
    sem.leave_wait();
    sem.leave_wait(); // Saturating underflow protection.
    assert!(!sem.has_waiters());
    assert_eq!(sem.waiter_count(), 0);

    let kuid = sem.kuid();
    assert!(!is_semaphore_destroyed(0));
    assert!(!is_semaphore_destroyed(kuid));
    let before = destroyed_sem_count();
    sem.destroy();
    assert!(is_semaphore_destroyed(kuid));
    assert!(destroyed_sem_count() >= before);
    assert_eq!(sem.increment(), Err(KernReturn::Terminated));
    assert_eq!(sem.increment_and_has_waiters(), Err(KernReturn::Terminated));
}

#[test]
fn test_destroyed_sem_16_shard_concurrent_stress() {
    let mut handles = Vec::new();
    for _ in 0..8 {
        handles.push(thread::spawn(|| {
            let mut kuids = Vec::new();
            for _ in 0..16 {
                let s = MachSemaphore::new(1);
                kuids.push(s.kuid());
                s.destroy();
            }
            for &k in kuids.iter().rev().take(4) {
                let _ = is_semaphore_destroyed(k);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }
}

#[test]
fn test_named_memory_entry_fastpath_helpers() {
    let copy_entry = MachNamedMemoryEntry {
        byte_len: 16,
        protection: 3,
        data_offset: 0,
        backing: NamedEntryBacking::CopyBytes(Arc::new(vec![0xAB; 16])),
    };
    assert!(copy_entry.is_copy());
    assert!(!copy_entry.is_shared());
    assert!(copy_entry.read_copy_slice(0, 0).is_empty());
    assert_eq!(copy_entry.read_copy_slice(4, 4), vec![0xAB; 4]);

    let empty_shared = MachNamedMemoryEntry {
        byte_len: 4096,
        protection: 3,
        data_offset: 0,
        backing: NamedEntryBacking::SharedPages {
            phys_addrs: Arc::new(Vec::new()),
            keep_alive_frames: None,
            sim_rw_pages: None,
        },
    };
    assert!(empty_shared.is_shared());
    assert!(!empty_shared.is_copy());
    assert_eq!(empty_shared.read_copy_slice(0, 32), vec![0u8; 32]);
}

#[test]
fn test_mk_timer_shadow_mirror_arm_cancel_destroy() {
    let mut ipc = IpcSpace::new(92_043);
    let timer_name = ipc.allocate_mk_timer_port();
    let port = ipc.lookup_receive_only(timer_name).expect("timer port");
    let kuid = port.kuid();
    assert!(ipc.has_mk_timers());
    assert_eq!(mk_timer_shadow_state(kuid), (false, 0));

    let future_dl = monotonic_ns().saturating_add(60_000_000_000);
    let before = armed_mk_timer_count();
    port.arm_mk_timer(future_dl).expect("arm future");
    assert!(has_any_armed_mk_timer());
    assert_eq!(armed_mk_timer_count(), before + 1);
    assert_eq!(mk_timer_shadow_state(kuid), (true, future_dl));
    assert_eq!(ipc.next_mk_timer_deadline_ns(), Some(future_dl));

    let prev = port.cancel_mk_timer().expect("cancel");
    assert_eq!(prev, future_dl);
    assert_eq!(mk_timer_shadow_state(kuid), (false, 0));
    assert_eq!(ipc.next_mk_timer_deadline_ns(), None);

    // Re-arm and verify destroy clears shadow entry.
    let future_dl2 = monotonic_ns().saturating_add(120_000_000_000);
    port.arm_mk_timer(future_dl2).expect("re-arm");
    assert_eq!(mk_timer_shadow_state(kuid), (true, future_dl2));
    ipc.destroy_mk_timer_port(timer_name).expect("destroy timer");
    assert_eq!(mk_timer_shadow_state(kuid), (false, 0));
    assert!(!ipc.has_mk_timers());
}
