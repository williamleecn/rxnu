#![forbid(unsafe_code)]

//! Wave 13 Track 4 integration tests for full `IrqRwLock` upgrades and lock-free
//! `ACTIVE_FB_COUNT` / VBlank / `IOSurface` hot-cache fast-paths across `drv-iographics`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_iographics::accelerator::{
    AccelDeviceCaps, AcceleratorBackend, IoAcceleratorService,
};
use drv_iographics::consts::{
    K_IOACCEL_CONNECT_SHARED, K_IOACCEL_CONNECT_SURFACE, K_IOACCEL_SHARED_CREATE_SHMEM,
    K_IOACCEL_SHARED_GET_STATE, K_IOACCEL_SURF_FLUSH, K_IOACCEL_SURF_READ_LOCK_OPTIONS,
    K_IOACCEL_SURF_SET_ID_MODE, K_IOFB_EXT_GET_ATTRIBUTE, K_IOFB_EXT_SET_ATTRIBUTE,
    K_IOFB_SERVER_CONNECT_TYPE, K_IO_ATTR_WSRV,
};
use drv_iographics::framebuffer::{
    active_framebuffer_count, tick_all_framebuffers_vblank, DisplayModeDesc, FramebufferBackend,
    IoFramebufferService,
};
use drv_iographics::hid_system::publish_hid_system;
use drv_iographics::iosurface_shared_backing::{
    IoSurfaceCreateSpec, IoSurfaceSharedRegistry, IoSurfaceSharedRootService,
    K_IOSURFACE_LOCK_READ_ONLY, K_IOSURFACE_PIXEL_FORMAT_BGRA, K_IOSURFACE_ROW_ALIGN_BYTES,
    K_IOSURFACE_SEL_IS_IN_USE, K_IOSURFACE_SEL_LOCK, K_IOSURFACE_SEL_LOOKUP,
    K_IOSURFACE_SEL_UNLOCK,
};
use rio_kit::{IoRegistry, MethodArgs, ServiceInstance, TaskCredentials};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::KernReturn;
use rxnu_osserialize::PropMap;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

struct MockFbBackend {
    modes: Vec<DisplayModeDesc>,
}

impl MockFbBackend {
    fn new() -> Self {
        Self {
            modes: vec![DisplayModeDesc::simple_32bpp(1, 1280, 800, 60)],
        }
    }
}

impl FramebufferBackend for MockFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "MockWave13Framebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.modes.clone()
    }
    fn current_mode(&self) -> (i32, i32) {
        (1, 0)
    }
    fn set_display_mode(&self, _mode_id: i32, _depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        Ok(self.modes[0])
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        Vec::new()
    }
    fn vram_size_bytes(&self) -> u64 {
        1280 * 800 * 4
    }
}

struct MockAccelBackend;

impl AcceleratorBackend for MockAccelBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "AGXAcceleratorG15G",
            model_name: "RXNU Wave13 GPU".to_string(),
            metal_plugin_name: "AGXMetalG15G".to_string(),
            metal_plugin_class_name: "AGXG15GDevice".to_string(),
            iogl_bundle_name: "AppleMetalOpenGLRenderer".to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: 0x0102_0002,
            vram_total_mb: 2048,
            vendor_id: 0x106B,
            device_id: 0x0001,
            max_buffer_length: 1024 * 1024 * 256,
            supports_metal: true,
        }
    }
}

fn bgra_spec(width: u32, height: u32) -> IoSurfaceCreateSpec {
    let raw_bpr = width * 4;
    let bytes_per_row =
        (raw_bpr + K_IOSURFACE_ROW_ALIGN_BYTES - 1) & !(K_IOSURFACE_ROW_ALIGN_BYTES - 1);
    IoSurfaceCreateSpec {
        width,
        height,
        bytes_per_element: 4,
        element_width: 1,
        element_height: 1,
        bytes_per_row,
        alloc_size: (bytes_per_row as usize) * (height as usize),
        buffer_offset: 0,
        pixel_format: K_IOSURFACE_PIXEL_FORMAT_BGRA,
        cache_mode: 0,
        subsampling: 0,
        parent_id: 0,
        is_global: true,
        is_planar: false,
        planes: Vec::new(),
        creation_properties: None,
    }
}

fn root_creds(pid: u32) -> TaskCredentials {
    TaskCredentials {
        pid,
        uid: 0,
        is_root: true,
    }
}

#[test]
fn framebuffer_count_and_vblank_rwlock_fastpaths() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let count_before = active_framebuffer_count();
    let b0 = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(active_framebuffer_count(), count_before);
        if count_before == 0 {
            assert_eq!(tick_all_framebuffers_vblank(16_666_667), 0);
        }
    }
    let a0 = snapshot_lock_stats();
    assert_eq!(a0.spin_fast, b0.spin_fast);
    assert_eq!(a0.rw_write_fast, b0.rw_write_fast);

    let reg = Arc::new(IoRegistry::new());
    let fb = IoFramebufferService::new(Arc::new(MockFbBackend::new()), 0, &reg);
    let count_live = active_framebuffer_count();
    assert!(count_live >= 1);

    let b1 = snapshot_lock_stats();
    let ticked = tick_all_framebuffers_vblank(16_666_667);
    let a1 = snapshot_lock_stats();
    assert!(ticked >= 1);
    assert!(a1.rw_read_fast > b1.rw_read_fast);
    assert!(fb.vbl_count() >= 1);

    drop(fb);
    let _ = tick_all_framebuffers_vblank(33_333_333);
}

#[test]
fn framebuffer_state_queries_use_shared_rw_read() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let reg = Arc::new(IoRegistry::new());
    let fb = IoFramebufferService::new(Arc::new(MockFbBackend::new()), 1, &reg);
    let uc = fb
        .new_user_client(&root_creds(88), K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("open IOFramebufferUserClient");

    let mut so = Vec::new();
    let mut bo = Vec::new();
    let mut set_args = MethodArgs {
        scalars_in: &[K_IO_ATTR_WSRV as u64, 1],
        struct_in: &[],
        scalars_out: &mut so,
        struct_out: &mut bo,
    };
    uc.call_sync(K_IOFB_EXT_SET_ATTRIBUTE, &mut set_args)
        .expect("set attribute");

    let before = snapshot_lock_stats();
    for _ in 0..16 {
        let _ = fb.bounds();
        let _ = fb.vbl_count();
        let _ = fb.notify_port_count();
        let _ = fb.startup_mode();
        let _ = fb.ack_notify_mask();
        let mut props = PropMap::new();
        fb.export_properties(&mut props);
        let mut gso = Vec::new();
        let mut gbo = Vec::new();
        let mut get_args = MethodArgs {
            scalars_in: &[K_IO_ATTR_WSRV as u64],
            struct_in: &[],
            scalars_out: &mut gso,
            struct_out: &mut gbo,
        };
        uc.call_sync(K_IOFB_EXT_GET_ATTRIBUTE, &mut get_args)
            .expect("get attribute");
        assert_eq!(gso, vec![1]);
    }
    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.spin_fast, before.spin_fast);
}

#[test]
fn accel_surface_shared_and_hid_system_use_shared_rw_read() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let accel = IoAcceleratorService::new(Arc::new(MockAccelBackend));
    let surf = accel
        .new_user_client(&root_creds(88), K_IOACCEL_CONNECT_SURFACE, None)
        .expect("open IOAccelSurface");
    let shared = accel
        .new_user_client(&root_creds(88), K_IOACCEL_CONNECT_SHARED, None)
        .expect("open IGAccelSharedUserClient");

    let (mut so, mut bo) = (Vec::new(), Vec::new());
    surf.call_sync(
        K_IOACCEL_SURF_SET_ID_MODE,
        &mut MethodArgs {
            scalars_in: &[42, 3],
            struct_in: &[],
            scalars_out: &mut so,
            struct_out: &mut bo,
        },
    )
    .expect("set surface id/mode");
    surf.call_sync(
        K_IOACCEL_SURF_FLUSH,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut so,
            struct_out: &mut bo,
        },
    )
    .expect("flush surface");
    shared
        .call_sync(
            K_IOACCEL_SHARED_CREATE_SHMEM,
            &mut MethodArgs {
                scalars_in: &[4096],
                struct_in: &[],
                scalars_out: &mut so,
                struct_out: &mut bo,
            },
        )
        .expect("create shmem");

    let reg = Arc::new(IoRegistry::new());
    let (hid, _) = publish_hid_system(&reg);

    let before = snapshot_lock_stats();
    for _ in 0..8 {
        let mut rso = Vec::new();
        let mut rbo = Vec::new();
        surf.call_sync(
            K_IOACCEL_SURF_READ_LOCK_OPTIONS,
            &mut MethodArgs {
                scalars_in: &[],
                struct_in: &[],
                scalars_out: &mut rso,
                struct_out: &mut rbo,
            },
        )
        .expect("read lock options");
        assert_eq!(rso, vec![42, 3]);

        rso.clear();
        rbo.clear();
        shared
            .call_sync(
                K_IOACCEL_SHARED_GET_STATE,
                &mut MethodArgs {
                    scalars_in: &[],
                    struct_in: &[],
                    scalars_out: &mut rso,
                    struct_out: &mut rbo,
                },
            )
            .expect("get shared state");
        assert_eq!(rso, vec![0, 1, 0]);

        let _ = hid.cursor_bounds();
        let _ = hid.read_ring_event(0);
        let mut hprops = PropMap::new();
        hid.export_properties(&mut hprops);
    }
    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.spin_fast, before.spin_fast);
}

#[test]
fn iosurface_hot_cache_hits_take_zero_write_or_spin_locks() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap();
    let shared_reg = Arc::new(IoSurfaceSharedRegistry::new());
    let root = IoSurfaceSharedRootService::new(Arc::clone(&shared_reg));
    let uc = root
        .new_user_client(&root_creds(88), 0, None)
        .expect("open IOSurfaceRootUserClient");

    let surf = shared_reg
        .create_surface(88, bgra_spec(64, 64))
        .expect("create surface");
    let sid = surf.surface_id as u64;
    let (mut so, mut bo) = (Vec::new(), Vec::new());
    uc.call_sync(
        drv_iographics::iosurface_shared_backing::K_IOSURFACE_SEL_LOOKUP,
        &mut MethodArgs {
            scalars_in: &[sid],
            struct_in: &[],
            scalars_out: &mut so,
            struct_out: &mut bo,
        },
    )
    .expect("lookup surface to warm hot_cache");

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        let mut lso = Vec::new();
        let mut lbo = Vec::new();
        uc.call_sync(
            K_IOSURFACE_SEL_LOCK,
            &mut MethodArgs {
                scalars_in: &[sid, K_IOSURFACE_LOCK_READ_ONLY as u64],
                struct_in: &[],
                scalars_out: &mut lso,
                struct_out: &mut lbo,
            },
        )
        .expect("lock read-only");
        lso.clear();
        lbo.clear();
        uc.call_sync(
            K_IOSURFACE_SEL_UNLOCK,
            &mut MethodArgs {
                scalars_in: &[sid, K_IOSURFACE_LOCK_READ_ONLY as u64],
                struct_in: &[],
                scalars_out: &mut lso,
                struct_out: &mut lbo,
            },
        )
        .expect("unlock read-only");
        lso.clear();
        lbo.clear();
        uc.call_sync(
            K_IOSURFACE_SEL_IS_IN_USE,
            &mut MethodArgs {
                scalars_in: &[sid],
                struct_in: &[],
                scalars_out: &mut lso,
                struct_out: &mut lbo,
            },
        )
        .expect("is_in_use");
    }
    let after = snapshot_lock_stats();
    assert!(after.rw_read_fast > before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
    assert_eq!(after.spin_fast, before.spin_fast);
}

#[test]
fn concurrent_hot_cache_readers_stress() {
    let shared_reg = Arc::new(IoSurfaceSharedRegistry::new());
    let root = IoSurfaceSharedRootService::new(Arc::clone(&shared_reg));
    let uc = root
        .new_user_client(&root_creds(88), 0, None)
        .expect("open IOSurfaceRootUserClient");

    let surf = shared_reg
        .create_surface(88, bgra_spec(32, 32))
        .expect("create surface");
    let sid = surf.surface_id as u64;
    let (mut so, mut bo) = (Vec::new(), Vec::new());
    uc.call_sync(
        K_IOSURFACE_SEL_LOOKUP,
        &mut MethodArgs {
            scalars_in: &[sid],
            struct_in: &[],
            scalars_out: &mut so,
            struct_out: &mut bo,
        },
    )
    .expect("lookup surface to warm hot_cache");

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let uc = Arc::clone(&uc);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                let mut lso = Vec::new();
                let mut lbo = Vec::new();
                uc.call_sync(
                    K_IOSURFACE_SEL_IS_IN_USE,
                    &mut MethodArgs {
                        scalars_in: &[sid],
                        struct_in: &[],
                        scalars_out: &mut lso,
                        struct_out: &mut lbo,
                    },
                )
                .expect("is_in_use");
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread");
    }
}
