#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_gop_fb::GopFramebufferBackend;
use drv_iographics::FramebufferBackend;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_osserialize::PropMap;

static STAT_GUARD: Mutex<()> = Mutex::new(());

fn make_headless_fb() -> FramebufferInfo {
    FramebufferInfo {
        phys_addr: 0,
        size_bytes: 0,
        width: 1280,
        height: 720,
        pixels_per_scanline: 1280,
        format: PixelFormat::Bgrx8888,
    }
}

#[test]
fn gop_fb_read_only_and_idle_vblank_zero_lock_fast_paths() {
    let _serial = STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let backend = GopFramebufferBackend::new(make_headless_fb());

    // Warm up any one-time initialization before snapshotting.
    let _ = backend.current_mode();
    let _ = backend.vram_size_bytes();

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(backend.current_mode(), (1, 0));
        assert!(!backend.display_modes().is_empty());
        assert_eq!(backend.edid_bytes().map(|e| e.len()), Some(128));
        assert!(backend.vram_size_bytes() > 0);
        let mut props = PropMap::new();
        backend.extra_properties(&mut props);
        assert!(props.get("RXNU_GOP_VRAMBytes").is_some());
        backend.on_vblank_tick();
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "expected 0 IrqSpinLock acquisitions on GOP read-only / idle-vblank fast-paths"
    );
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn gop_fb_cursor_and_scanout_mirror_concurrent_8_thread_rwlock_stress() {
    let _serial = STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let backend = GopFramebufferBackend::new(make_headless_fb());
    let mirror_hits = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let mh = Arc::clone(&mirror_hits);
    backend.attach_scanout_mirror(Arc::new(
        move |_io: &rxnu_hal::io::IoMem,
              _info: FramebufferInfo,
              _dims: (u32, u32, u32),
              _vbl: u64,
              _cur: u64| {
            mh.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        },
    ));

    let img = vec![0xFFu8; 4 * 4 * 4];
    backend.set_cursor_image(1, 4, 4, 0, 0, &img).unwrap();
    backend.set_cursor_state(10, 10, true, 1).unwrap();

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let b = Arc::clone(&backend);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            if tid < 6 {
                for _ in 0..150 {
                    let snap = b.cursor_snapshot();
                    assert_eq!(snap.width, 4);
                    assert_eq!(snap.height, 4);
                    let _ = b.read_pixel(10, 10);
                    let _ = b.vram_size_bytes();
                    let _ = b.current_mode();
                }
            } else {
                for i in 0..60i32 {
                    let _ = b.set_cursor_state(10 + i, 10 + (tid as i32), true, 1);
                    let _ = b.fill_rect(0, 0, 8, 8, 0x0011_2233 + (i as u32));
                    b.on_vblank_tick();
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    let after = snapshot_lock_stats();

    assert!(
        after.rw_read_fast + after.rw_read_contended > before.rw_read_fast + before.rw_read_contended,
        "expected IrqRwLock shared read activity under 8-thread stress"
    );
    assert!(
        after.rw_write_fast + after.rw_write_contended
            > before.rw_write_fast + before.rw_write_contended,
        "expected IrqRwLock write activity under 8-thread stress"
    );
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "drv-gop-fb hot paths should not touch IrqSpinLock"
    );
    assert!(backend.cursor_snapshot().state_updates >= 120);
}
