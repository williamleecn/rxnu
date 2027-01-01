#![forbid(unsafe_code)]

//! Wave 11 Track 8 integration tests verifying `IrqRwLock` + lock-free atomic
//! fast-paths on `VirtioGopScanoutMirror`, `VirtioFramebufferBackend`, and
//! `VirtioAcceleratorBackend`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_iographics::{
    AccelCommandSubmission, AccelDisplayPipeFlip, AccelResourceKind, AcceleratorBackend,
    FramebufferBackend,
};
use drv_virtio_gpu::{
    IoSurfaceRootService, VirtioAcceleratorBackend, VirtioFramebufferBackend,
    VirtioGopScanoutMirror, GOP_MIRROR_ACTIVE_VBL_STRIDE,
};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_osserialize::{OsValue, PropMap};

static STATS_GATE: Mutex<()> = Mutex::new(());

fn total_locks(s: rxnu_hal::sync::LockStatSnapshot) -> u64 {
    s.spin_fast
        + s.spin_contended
        + s.rw_read_fast
        + s.rw_read_contended
        + s.rw_write_fast
        + s.rw_write_contended
}

#[test]
fn test_gop_mirror_unbound_zero_lock_fast_paths() {
    let _gate = STATS_GATE.lock().unwrap();
    let svc = IoSurfaceRootService::new();
    let mirror = VirtioGopScanoutMirror::new(svc, None);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(mirror.mirror_surface_id(), 0);
        assert_eq!(mirror.scanline_hash(0), None);
        assert_eq!(mirror.read_mirrored_pixel_bgrx(0, 0), None);
        let t = mirror.telemetry();
        assert_eq!(t.surface_id, 0);
        assert_eq!(t.dims, (0, 0));
        assert_eq!(t.current_vbl_stride, GOP_MIRROR_ACTIVE_VBL_STRIDE);
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after) - total_locks(before),
        0,
        "unbound VirtioGopScanoutMirror reads must take 0 locks (before={before:?}, after={after:?})"
    );
}

#[test]
fn test_iographics_fb_and_accel_zero_lock_fast_paths() {
    let _gate = STATS_GATE.lock().unwrap();
    let svc = IoSurfaceRootService::new();
    let fb = VirtioFramebufferBackend::new_primary_2d(svc.clone(), None);
    let accel = VirtioAcceleratorBackend::new(svc, None, 0);

    let initial_sid = fb.scanout_surface_id();
    assert!(initial_sid > 0);
    let initial_mode = fb.current_mode();
    assert!(initial_mode.0 > 0 && initial_mode.1 == 0);

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert_eq!(fb.scanout_surface_id(), initial_sid);
        assert_eq!(fb.damage_present_count(), 0);
        assert_eq!(fb.current_mode(), initial_mode);
        let mut props = PropMap::new();
        fb.extra_properties(&mut props);
        assert_eq!(props.get("ScanoutSurfaceID"), Some(&OsValue::u32(initial_sid)));
        assert_eq!(props.get("RXNU_VirtIO_GPU_Bound"), Some(&OsValue::Bool(false)));
        assert_eq!(props.get("RXNU_VirtIO_Primary2D"), Some(&OsValue::Bool(true)));
        assert_eq!(accel.submitted_command_count(), 0);
        assert_eq!(accel.last_flipped_surface(), 0);
        assert_eq!(accel.software_flip_count(), 0);
    }
    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after) - total_locks(before),
        0,
        "fb/accel atomic fast-path reads must take 0 locks (before={before:?}, after={after:?})"
    );
}

#[test]
fn test_bridge_8_thread_barrier_concurrent_stress() {
    let _gate = STATS_GATE.lock().unwrap();
    const THREADS: usize = 8;
    const ITERS: usize = 64;

    let svc = IoSurfaceRootService::new();
    let mirror = VirtioGopScanoutMirror::new(svc.clone(), None);
    let fb = VirtioFramebufferBackend::new_primary_2d(svc.clone(), None);
    let accel = VirtioAcceleratorBackend::new(svc, None, 0);

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for t in 0..THREADS {
        let mirror = Arc::clone(&mirror);
        let fb = Arc::clone(&fb);
        let accel = Arc::clone(&accel);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..ITERS {
                // Concurrent unbound GOP mirror reads (0-lock fast-path).
                assert_eq!(mirror.mirror_surface_id(), 0);
                assert_eq!(mirror.scanline_hash(i as u32), None);
                assert_eq!(mirror.telemetry().surface_id, 0);

                // Concurrent Framebuffer shared reads & atomic writes.
                let modes = fb.display_modes();
                assert!(!modes.is_empty());
                let _ = fb.current_mode();
                let _ = fb.cursor_snapshot();
                let _ = fb.last_dirty_rect();
                let mut props = PropMap::new();
                fb.extra_properties(&mut props);
                assert!(props.get("ScanoutSurfaceID").is_some());
                let _ = fb.present_damage(0, 0, 16, 16);

                if (t + i) % 8 == 0 {
                    let _ = fb.set_cursor_state(i as i32, t as i32, true, i as u32);
                }

                // Concurrent Accelerator submissions, flips, and resource alloc/free.
                let sub = AccelCommandSubmission {
                    queue_id: t as u32,
                    shmem_id: 0,
                    cmd_offset: 0,
                    cmd_size: 0,
                    fence_value: (i as u64) + 1,
                    payload: Vec::new(),
                };
                let fence = accel.submit_command_buffer(&sub).expect("submit ok");
                assert!(fence >= 1);

                let flip = AccelDisplayPipeFlip {
                    pipe_index: 0,
                    surface_id: (t as u32) + 1,
                    swap_interval: 1,
                    options: 0,
                };
                let _ = accel.display_pipe_flip(&flip).expect("flip ok");

                let rid = ((t * ITERS + i) as u32) + 100;
                let desc = accel
                    .alloc_resource(rid, AccelResourceKind::Buffer, 4096, 0, 0, 0, 0)
                    .expect("alloc buffer ok");
                assert_eq!(desc.resource_id, rid);
                accel.free_resource(rid).expect("free buffer ok");
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let expected = (THREADS * ITERS) as u64;
    assert_eq!(fb.damage_present_count(), expected);
    assert_eq!(accel.submitted_command_count(), expected);
    assert_eq!(accel.software_flip_count(), expected);
    assert!(accel.last_flipped_surface() >= 1 && accel.last_flipped_surface() <= THREADS as u32);
}
