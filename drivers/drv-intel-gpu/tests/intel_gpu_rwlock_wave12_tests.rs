#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_intel_gpu::{
    classify_intel_device_id, GgttManager, IntelCommandEngine, IntelDisplayEngine, IntelGpuDriver,
    IntelMmioBus, SimulatedMmioBus, BAR0_TOTAL_LEN, GGTT_SIZE_8MB, INTEL_DEV_TGL_GT2_A,
};
use rxnu_hal::sync::snapshot_lock_stats;

static STAT_GUARD: Mutex<()> = Mutex::new(());

fn make_intel_stack() -> (
    Arc<SimulatedMmioBus>,
    Arc<GgttManager>,
    Arc<IntelDisplayEngine>,
    Arc<IntelCommandEngine>,
) {
    let platform = classify_intel_device_id(INTEL_DEV_TGL_GT2_A).unwrap();
    let mmio = SimulatedMmioBus::new();
    let bus: Arc<dyn IntelMmioBus> = Arc::clone(&mmio) as Arc<dyn IntelMmioBus>;
    let ggtt = GgttManager::new(platform.gen, Arc::clone(&bus), GGTT_SIZE_8MB);
    let display = IntelDisplayEngine::new(platform, Arc::clone(&bus)).unwrap();
    let cmd = IntelCommandEngine::new(
        platform,
        bus,
        Arc::clone(&ggtt),
        Arc::clone(&display),
        256,
    )
    .unwrap();
    (mmio, ggtt, display, cmd)
}

#[test]
fn intel_gpu_unbound_and_mirror_queries_zero_lock_fast_paths() {
    let _serial = STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let driver = IntelGpuDriver::new();
    let (mmio, ggtt, display, cmd) = make_intel_stack();

    // Prime counters to verify steady-state 0-lock reads.
    let _ = driver.bound_count();
    let _ = cmd.submitted_batch_count();
    let _ = ggtt.active_mapping_count();

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(driver.bound_count(), 0);
        assert!(driver.controllers().is_empty());
        assert_eq!(mmio.len(), BAR0_TOTAL_LEN);
        assert_eq!(ggtt.active_mapping_count(), 6);
        assert_eq!(display.primary_surface_ggtt(0), 0);
        assert_eq!(display.cursor_surface_ggtt(0), 0);
        assert_eq!(display.pipe_counters(0), (0, 0));
        assert_eq!(cmd.submitted_batch_count(), 0);
        assert_eq!(cmd.active_resource_count(), 0);
        assert!(cmd.submitted_descriptors().is_empty());
        assert_eq!(cmd.completed_fence(), 0);
    }
    let after = snapshot_lock_stats();

    assert_eq!(after.spin_fast - before.spin_fast, 0);
    assert_eq!(after.rw_read_fast - before.rw_read_fast, 0);
    assert_eq!(after.rw_write_fast - before.rw_write_fast, 0);
}

#[test]
fn intel_gpu_concurrent_8_thread_rwlock_stress() {
    let _serial = STAT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let (mmio, ggtt, display, cmd) = make_intel_stack();
    display.set_default_primary_ggtt(0, 0x0010_0000);
    let _ = cmd.submit_rcs0_packet(None, 1).unwrap();

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let m = Arc::clone(&mmio);
        let g = Arc::clone(&ggtt);
        let d = Arc::clone(&display);
        let c = Arc::clone(&cmd);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            if tid < 6 {
                for _ in 0..120 {
                    assert_eq!(d.primary_surface_ggtt(0), 0x0010_0000);
                    assert!(c.submitted_batch_count() >= 1);
                    assert!(!c.submitted_descriptors().is_empty());
                    assert!(!c.last_lrc_page1().is_empty());
                    assert!(!c.last_ring_dwords().is_empty());
                    assert!(g.active_mapping_count() >= 6);
                    let _ = m.read_raw_reg(0x44200);
                    let _ = m.write_log().len();
                    let _ = c.completed_fence();
                }
            } else {
                for i in 0..30u64 {
                    let fence = 10 + (tid as u64) * 100 + i;
                    let _ = c.submit_rcs0_packet(None, fence).unwrap();
                    let _ = d.flip_primary_surface(0, 0x0010_0000).unwrap();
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
        "expected IrqRwLock shared reads under 8-thread Intel GPU stress"
    );
    assert!(
        after.rw_write_fast + after.rw_write_contended
            > before.rw_write_fast + before.rw_write_contended,
        "expected IrqRwLock writes under 8-thread Intel GPU stress"
    );
    assert_eq!(
        after.spin_fast - before.spin_fast,
        0,
        "drv-intel-gpu hot paths should not touch IrqSpinLock"
    );
    assert_eq!(cmd.submitted_batch_count(), 61);
    assert!(display.pipe_counters(0).1 >= 60);
    assert_eq!(cmd.active_resource_count(), 0);
}
