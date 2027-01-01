#![forbid(unsafe_code)]

//! Wave 8 Track 9 integration tests for the 16-shard 64B-aligned `IOSurface` registry
//! and lock-free / `IrqRwLock` `bound_gpu` & `active_mode` fast-paths.

use std::sync::{Arc, Barrier};
use std::thread;

use drv_virtio_gpu::consts::IOSURFACE_PIXEL_FORMAT_BGRA;
use drv_virtio_gpu::iosurface_legacy::{iosurface_shard_index, IOSURFACE_SHARDS};
use drv_virtio_gpu::IoSurfaceRootService;
use rio_kit::ServiceInstance;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_iosurface_shard_alignment_and_distribution_256() {
    assert_eq!(IOSURFACE_SHARDS, 16);
    let align = IoSurfaceRootService::shard_alignment();
    assert!(align >= 64, "shard alignment must be >= 64B, got {align}");
    assert_eq!(align % 64, 0, "shard alignment must be a multiple of 64B");

    let mut counts = [0usize; IOSURFACE_SHARDS];
    for id in 1u32..=256 {
        let idx = iosurface_shard_index(id);
        assert!(idx < IOSURFACE_SHARDS);
        counts[idx] += 1;
    }

    let total: usize = counts.iter().sum();
    assert_eq!(total, 256);

    for (shard, &count) in counts.iter().enumerate() {
        assert!(
            count > 0,
            "shard {shard} received 0 of 256 surface IDs (distribution: {counts:?})"
        );
    }
    let min_c = *counts.iter().min().unwrap();
    let max_c = *counts.iter().max().unwrap();
    assert!(
        min_c >= 6 && max_c <= 32,
        "SplitMix64 distribution across 256 IDs skewed unexpectedly: {counts:?}"
    );
}

#[test]
fn test_iosurface_8_thread_concurrent_lifecycle_and_count_invariant() {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 32;

    let svc = Arc::new(IoSurfaceRootService::new());
    assert_eq!(svc.active_surface_count(), 0);
    assert_eq!(svc.active_display_mode(), (1280, 800));

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for t in 0..THREADS {
        let svc = Arc::clone(&svc);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut local_ids = Vec::with_capacity(OPS_PER_THREAD);

            // Phase 1: create surfaces and immediately look them up.
            for i in 0..OPS_PER_THREAD {
                let (id, alloc_bytes, stride, pages) = svc
                    .create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA)
                    .expect("create_surface should succeed");
                assert!(id > 0);
                assert!(alloc_bytes >= 64 * 64 * 4);
                assert_eq!(stride, 256);
                assert!(pages >= 1);

                let (addrs, w, h, s, _live) = svc
                    .surface_backing_info(id)
                    .expect("newly created surface must be visible");
                assert_eq!(w, 64);
                assert_eq!(h, 64);
                assert_eq!(s, 256);
                assert_eq!(addrs.len(), pages);

                // Interleave lock-free display mode queries.
                let mode = svc.active_display_mode();
                assert!(mode.0 > 0 && mode.1 > 0);

                // Periodically destroy half the surfaces early to mix mutations.
                if (i + t) % 2 == 0 {
                    assert!(svc.release_surface(id));
                    assert!(svc.surface_phys_frames(id).is_none());
                    assert!(!svc.release_surface(id));
                } else {
                    local_ids.push(id);
                }
            }

            // Phase 2: verify remaining local surfaces, reconfigure one, and release all.
            for &id in &local_ids {
                let (addrs, w, h, _s, _live) = svc
                    .surface_backing_info(id)
                    .expect("retained surface must remain present");
                assert_eq!((w, h), (64, 64));
                assert!(!addrs.is_empty());

                let new_stride = svc
                    .reconfigure_surface_geometry(id, 32, 32)
                    .expect("reconfigure_surface_geometry should succeed");
                assert_eq!(new_stride, 128);
            }

            for id in local_ids {
                assert!(svc.release_surface(id));
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(svc.active_surface_count(), 0);
    let counts = svc.shard_counts();
    assert_eq!(counts.iter().sum::<usize>(), 0);

    let mut props = PropMap::new();
    svc.export_properties(&mut props);
    assert_eq!(props.get("AllocatedSurfaces"), Some(&OsValue::u64(0)));
}

#[test]
fn test_iosurface_unbound_mode_fast_path_and_shard_count_sum() {
    let svc = IoSurfaceRootService::new();
    assert_eq!(svc.active_display_mode(), (1280, 800));

    let mut ids = Vec::new();
    for _ in 0..48 {
        let (id, _, _, _) = svc
            .create_surface(32, 32, 4, IOSURFACE_PIXEL_FORMAT_BGRA)
            .expect("create_surface should succeed");
        ids.push(id);
    }

    assert_eq!(svc.active_surface_count(), 48);
    let shard_sum: usize = svc.shard_counts().iter().sum();
    assert_eq!(shard_sum, 48);

    let mut props = PropMap::new();
    svc.export_properties(&mut props);
    assert_eq!(props.get("AllocatedSurfaces"), Some(&OsValue::u64(48)));

    // Verify mode switch updates packed AtomicU64 active_mode without a bound GPU.
    let (w, h, sw, flips) = svc
        .switch_display_mode(1024, 768)
        .expect("switch_display_mode should succeed");
    assert_eq!((w, h), (1024, 768));
    assert!(sw >= 1 && flips >= 1);
    assert_eq!(svc.active_display_mode(), (1024, 768));

    for id in ids {
        assert!(svc.release_surface(id));
    }
    assert_eq!(svc.active_surface_count(), 0);
    assert_eq!(svc.shard_counts().iter().sum::<usize>(), 0);
}
