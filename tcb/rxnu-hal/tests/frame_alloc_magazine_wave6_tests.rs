//! Wave 6 Track 2 `rxnu-hal` integration tests for the 64B-aligned per-CPU physical frame
//! magazine allocator (`mm_frame_alloc::per_cpu_mag`).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_hal::mm::{
    alloc_frame, alloc_frames_batch, allocated_frame_count, copy_from_phys, copy_to_phys,
    dealloc_frame, dealloc_frames_batch, kmod_shared_alloc_frame, kmod_shared_dealloc_frame,
    total_managed_frame_count, with_host_frame_arena, PhysFrame, PAGE_SIZE,
};
use rxnu_hal::HalError;

fn assert_frame_zeroed(pa: u64) {
    let mut buf = [0xAAu8; PAGE_SIZE];
    copy_from_phys(pa, &mut buf).expect("copy_from_phys on live frame");
    assert!(
        buf.iter().all(|&b| b == 0),
        "allocated frame 0x{:x} must be zero-filled",
        pa
    );
}

#[test]
fn wave6_magazine_refill_accounting_and_zeroing() {
    with_host_frame_arena(128, || {
        assert_eq!(total_managed_frame_count(), 128);
        assert_eq!(allocated_frame_count(), 0);

        // First single-frame alloc refills the magazine batch (32 extra frames) internally,
        // yet allocated_frame_count() must report exactly 1 live frame.
        let f0 = alloc_frame().expect("first frame alloc");
        assert_frame_zeroed(f0.phys_addr());
        assert_eq!(allocated_frame_count(), 1);

        // Next 32 single-frame allocs should be served cleanly with distinct zeroed addresses.
        let mut seen = BTreeSet::new();
        seen.insert(f0.phys_addr());
        let mut frames = vec![f0];
        for i in 1..=32 {
            let f = alloc_frame().expect("magazine-hit frame alloc");
            assert_frame_zeroed(f.phys_addr());
            assert!(
                seen.insert(f.phys_addr()),
                "duplicate physical frame 0x{:x} at iter {}",
                f.phys_addr(),
                i
            );
            // Poison frame to verify subsequent reuse scrubs it back to zero.
            let poison = [0x5Au8 ^ (i as u8); PAGE_SIZE];
            copy_to_phys(f.phys_addr(), &poison).unwrap();
            frames.push(f);
            assert_eq!(allocated_frame_count(), i + 1);
        }

        // Drop all 33 frames individually via PhysFrame::drop -> pushed into magazine.
        drop(frames);
        assert_eq!(allocated_frame_count(), 0);

        // Re-allocating 33 frames must return scrubbed all-zero frames and exact accounting.
        let mut reused = Vec::with_capacity(33);
        for _ in 0..33 {
            let f = alloc_frame().expect("reused frame alloc");
            assert_frame_zeroed(f.phys_addr());
            reused.push(f);
        }
        assert_eq!(allocated_frame_count(), 33);
        dealloc_frames_batch(&mut reused);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn wave6_magazine_drain_above_capacity_and_exact_reclaim() {
    with_host_frame_arena(160, || {
        let mut frames: Vec<PhysFrame> = Vec::with_capacity(160);
        let mut all_pas = BTreeSet::new();

        for i in 0..160usize {
            let f = alloc_frame().expect("alloc within 160-frame arena");
            let pa = f.phys_addr();
            assert!(all_pas.insert(pa), "duplicate PA 0x{:x}", pa);
            assert_frame_zeroed(pa);
            let poison = [0xC3u8.wrapping_add(i as u8); PAGE_SIZE];
            copy_to_phys(pa, &poison).unwrap();
            frames.push(f);
        }
        assert_eq!(allocated_frame_count(), 160);
        assert_eq!(alloc_frame(), Err(HalError::OutOfMemory));

        // Dropping 160 frames one-by-one triggers multiple 32-frame batch drains (cap = 64).
        for (idx, f) in frames.into_iter().enumerate() {
            dealloc_frame(f);
            assert_eq!(allocated_frame_count(), 159 - idx);
        }
        assert_eq!(allocated_frame_count(), 0);

        // All 160 frames must be re-allocatable and scrubbed to zero.
        let mut second_pas = BTreeSet::new();
        let mut second_frames = Vec::with_capacity(160);
        for _ in 0..160usize {
            let f = alloc_frame().expect("re-alloc after magazine drains");
            assert_frame_zeroed(f.phys_addr());
            assert!(second_pas.insert(f.phys_addr()));
            second_frames.push(f);
        }
        assert_eq!(second_pas, all_pas);
        assert_eq!(allocated_frame_count(), 160);
        dealloc_frames_batch(&mut second_frames);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn wave6_low_memory_drain_fallback_for_batch_and_kmod_alloc() {
    with_host_frame_arena(100, || {
        // Allocate 1 frame so magazine caches 32 frames from FRAME_ALLOCATOR.
        let f0 = alloc_frame().unwrap();
        assert_eq!(allocated_frame_count(), 1);

        // Request 99 frames via alloc_frames_batch: must drain magazines so all 99 succeed!
        let mut batch = Vec::new();
        alloc_frames_batch(99, &mut batch).expect("batch alloc must drain magazines");
        assert_eq!(batch.len(), 99);
        assert_eq!(allocated_frame_count(), 100);
        assert_eq!(alloc_frame(), Err(HalError::OutOfMemory));

        // Return 1 frame via drop (goes into magazine, NOT FRAME_ALLOCATOR directly).
        dealloc_frame(f0);
        assert_eq!(allocated_frame_count(), 99);

        // kmod_shared_alloc_frame bypasses magazines on fast path, so it must trigger drain fallback.
        let mut kmod_pa = 0u64;
        assert_eq!(kmod_shared_alloc_frame(&mut kmod_pa), 0);
        assert_ne!(kmod_pa, 0);
        assert_frame_zeroed(kmod_pa);
        assert_eq!(allocated_frame_count(), 100);

        kmod_shared_dealloc_frame(kmod_pa);
        assert_eq!(allocated_frame_count(), 99);
        dealloc_frames_batch(&mut batch);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn wave6_host_arena_reset_clears_stale_magazine_entries() {
    with_host_frame_arena(80, || {
        let frames: Vec<PhysFrame> = (0..40).map(|_| alloc_frame().unwrap()).collect();
        drop(frames);
        assert_eq!(allocated_frame_count(), 0);
    });

    // Second smaller arena must not see any stale physical addresses from the first arena.
    with_host_frame_arena(16, || {
        assert_eq!(total_managed_frame_count(), 16);
        assert_eq!(allocated_frame_count(), 0);
        let mut frames = Vec::new();
        for _ in 0..16 {
            let f = alloc_frame().expect("fresh arena alloc");
            assert_frame_zeroed(f.phys_addr());
            frames.push(f);
        }
        assert_eq!(allocated_frame_count(), 16);
        assert_eq!(alloc_frame(), Err(HalError::OutOfMemory));
        drop(frames);
        assert_eq!(allocated_frame_count(), 0);
    });
}

#[test]
fn wave6_eight_thread_concurrent_alloc_drop_stress_no_duplicates() {
    const ARENA_FRAMES: usize = 512;
    const THREADS: usize = 8;
    const ITERS_PER_THREAD: usize = 20;

    with_host_frame_arena(ARENA_FRAMES, || {
        let live_set: Arc<Mutex<BTreeSet<u64>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let mut handles = Vec::with_capacity(THREADS);

        for tid in 0..THREADS {
            let live_set = Arc::clone(&live_set);
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(16);
                for iter in 0..ITERS_PER_THREAD {
                    let burst = 1 + ((tid + iter) % 8);
                    for _ in 0..burst {
                        if let Ok(f) = alloc_frame() {
                            let pa = f.phys_addr();
                            assert_frame_zeroed(pa);
                            {
                                let mut g = live_set.lock().unwrap();
                                assert!(
                                    g.insert(pa),
                                    "concurrent duplicate live PA 0x{:x} on tid={} iter={}",
                                    pa,
                                    tid,
                                    iter
                                );
                            }
                            let tag = ((tid as u8) << 4) ^ (iter as u8);
                            let pattern = [tag; 16];
                            copy_to_phys(pa, &pattern).unwrap();
                            local.push(f);
                        }
                    }
                    // Release all frames held by this thread in this burst.
                    for f in local.drain(..) {
                        let pa = f.phys_addr();
                        {
                            let mut g = live_set.lock().unwrap();
                            assert!(g.remove(&pa), "missing live PA 0x{:x} on drop", pa);
                        }
                        drop(f);
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread panicked");
        }

        assert!(live_set.lock().unwrap().is_empty());
        assert_eq!(allocated_frame_count(), 0);
    });
}
