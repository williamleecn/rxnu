#![forbid(unsafe_code)]

//! Wave 38 Track 9 (Phase 267): 8-thread concurrent shared-read stress suite
//! exercising display modes, EDID query, VBL counter/tick, cursor/attribute
//! state, and IOSurface hot-cache lookups under pure `IrqRwLock` synchronization.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use drv_iographics::consts::{
    K_IOFB_EXT_GET_ATTRIBUTE, K_IOFB_EXT_SET_ATTRIBUTE, K_IOFB_SERVER_CONNECT_TYPE, K_IO_ATTR_WSRV,
};
use drv_iographics::display::{parse_edid_identity, synthesize_default_edid_128, AppleDisplayService};
use drv_iographics::framebuffer::{
    active_framebuffer_count, tick_all_framebuffers_vblank, DisplayModeDesc, FramebufferBackend,
    IoFramebufferService,
};
use drv_iographics::iosurface_shared_backing::{
    IoSurfaceCreateSpec, IoSurfaceSharedRegistry, IoSurfaceSharedRootService,
    K_IOSURFACE_PIXEL_FORMAT_BGRA, K_IOSURFACE_ROW_ALIGN_BYTES, K_IOSURFACE_SEL_IS_IN_USE,
    K_IOSURFACE_SEL_LOOKUP,
};
use rio_kit::{IoRegistry, MethodArgs, ServiceInstance, TaskCredentials};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::PropMap;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

struct MockRwFbBackend {
    modes: Vec<DisplayModeDesc>,
    edid: Vec<u8>,
    cursor_state: IrqRwLock<(i32, i32, bool, u32)>,
}

impl MockRwFbBackend {
    fn new(width: u32, height: u32) -> Self {
        let edid = synthesize_default_edid_128(width, height, 60, "RXN").to_vec();
        Self {
            modes: vec![
                DisplayModeDesc::simple_32bpp(1, width, height, 60),
                DisplayModeDesc::simple_32bpp(2, width / 2, height / 2, 60),
            ],
            edid,
            cursor_state: IrqRwLock::new((64, 64, true, 0)),
        }
    }
}

impl FramebufferBackend for MockRwFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "MockWave38Framebuffer"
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
        1920 * 1080 * 4
    }
    fn edid_bytes(&self) -> Option<Vec<u8>> {
        Some(self.edid.clone())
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
fn w38_t9_display_modes_and_edid_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let backend = Arc::new(MockRwFbBackend::new(1920, 1080));
    let edid = backend.edid_bytes().expect("edid bytes");
    let display = AppleDisplayService::new(edid.clone(), 0x80, String::from("w38-disp"));

    let before = snapshot_lock_stats();
    assert_eq!(backend.display_modes().len(), 2);
    assert_eq!(backend.current_mode(), (1, 0));
    assert_eq!(display.edid().len(), 128);
    let parsed = parse_edid_identity(display.edid());
    assert_ne!(parsed.vendor_id, 0);
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert_eq!(stat_delta(before.rw_write_contended, after.rw_write_contended), 0);
}

#[test]
fn w38_t9_vblank_tick_and_framebuffer_queries_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let reg = Arc::new(IoRegistry::new());
    let backend = Arc::new(MockRwFbBackend::new(1280, 800));
    let fb = IoFramebufferService::new(backend, 0, &reg);
    assert!(active_framebuffer_count() >= 1);

    let before = snapshot_lock_stats();
    let ticked = tick_all_framebuffers_vblank(16_666_667);
    assert!(ticked >= 1);
    assert!(fb.vbl_count() >= 1);
    assert_eq!(fb.bounds().maxx, 1280);
    assert_eq!(fb.bounds().maxy, 800);
    let mut props = PropMap::new();
    fb.export_properties(&mut props);
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 1);
}

#[test]
fn w38_t9_cursor_state_rwlock_shared_reads_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let backend = Arc::new(MockRwFbBackend::new(1440, 900));
    *backend.cursor_state.write() = (320, 240, true, 1);

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        assert_eq!(*backend.cursor_state.read(), (320, 240, true, 1));
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 32);
}

#[test]
fn w38_t9_fb_attribute_get_zero_spin_and_zero_write() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let reg = Arc::new(IoRegistry::new());
    let fb = IoFramebufferService::new(Arc::new(MockRwFbBackend::new(1280, 720)), 0, &reg);
    let uc = fb
        .new_user_client(&root_creds(3801), K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("open IOFramebufferUserClient");

    let mut so = Vec::new();
    let mut bo = Vec::new();
    uc.call_sync(
        K_IOFB_EXT_SET_ATTRIBUTE,
        &mut MethodArgs {
            scalars_in: &[K_IO_ATTR_WSRV as u64, 1],
            struct_in: &[],
            scalars_out: &mut so,
            struct_out: &mut bo,
        },
    )
    .expect("set attribute");

    let before = snapshot_lock_stats();
    for _ in 0..16 {
        let mut gso = Vec::new();
        let mut gbo = Vec::new();
        uc.call_sync(
            K_IOFB_EXT_GET_ATTRIBUTE,
            &mut MethodArgs {
                scalars_in: &[K_IO_ATTR_WSRV as u64],
                struct_in: &[],
                scalars_out: &mut gso,
                struct_out: &mut gbo,
            },
        )
        .expect("get attribute");
        assert_eq!(gso, vec![1]);
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn w38_t9_iosurface_hot_cache_lookup_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let reg = Arc::new(IoSurfaceSharedRegistry::new());
    let created = reg.create_surface(3802, bgra_spec(64, 64)).expect("create surface");
    let surf_id = created.surface_id;
    let root = IoSurfaceSharedRootService::new(Arc::clone(&reg));
    let uc = root
        .new_user_client(&root_creds(3802), 0, None)
        .expect("open IOSurfaceRootUserClient");

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        let mut so = Vec::new();
        let mut bo = Vec::new();
        uc.call_sync(
            K_IOSURFACE_SEL_LOOKUP,
            &mut MethodArgs {
                scalars_in: &[surf_id as u64],
                struct_in: &[],
                scalars_out: &mut so,
                struct_out: &mut bo,
            },
        )
        .expect("lookup surface");
        assert_eq!(so[0], surf_id as u64);

        let mut uso = Vec::new();
        let mut ubo = Vec::new();
        uc.call_sync(
            K_IOSURFACE_SEL_IS_IN_USE,
            &mut MethodArgs {
                scalars_in: &[surf_id as u64],
                struct_in: &[],
                scalars_out: &mut uso,
                struct_out: &mut ubo,
            },
        )
        .expect("is_in_use");
        assert_eq!(uso, vec![0]);
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 1);
}

#[test]
fn w38_t9_8thread_barrier_concurrent_display_edid_vbl_cursor_iosurface() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let io_reg = Arc::new(IoRegistry::new());
    let backend = Arc::new(MockRwFbBackend::new(1920, 1080));
    let display = AppleDisplayService::new(
        backend.edid_bytes().expect("edid"),
        0x80,
        String::from("w38-8t"),
    );
    let backend_dyn: Arc<dyn FramebufferBackend> = Arc::clone(&backend) as Arc<dyn FramebufferBackend>;
    let fb = IoFramebufferService::new(backend_dyn, 0, &io_reg);
    let surf_reg = Arc::new(IoSurfaceSharedRegistry::new());
    let created = surf_reg
        .create_surface(3808, bgra_spec(128, 128))
        .expect("create surface");
    let surf_id = created.surface_id;
    let surf_root = Arc::new(IoSurfaceSharedRootService::new(Arc::clone(&surf_reg)));
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for t in 0u32..8 {
        let b_c = Arc::clone(&backend);
        let d_c = Arc::clone(&display);
        let fb_c = Arc::clone(&fb);
        let sr_c = Arc::clone(&surf_root);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let uc = sr_c
                .new_user_client(&root_creds(3810 + t), 0, None)
                .expect("open IOSurfaceRootUserClient");
            bar.wait();
            for _ in 0..32 {
                assert_eq!(b_c.display_modes().len(), 2);
                assert_eq!(d_c.edid().len(), 128);
                let _ = fb_c.vbl_count();
                let _ = tick_all_framebuffers_vblank(16_666_667);
                assert_eq!(*b_c.cursor_state.read(), (64, 64, true, 0));

                let mut so = Vec::new();
                let mut bo = Vec::new();
                uc.call_sync(
                    K_IOSURFACE_SEL_LOOKUP,
                    &mut MethodArgs {
                        scalars_in: &[surf_id as u64],
                        struct_in: &[],
                        scalars_out: &mut so,
                        struct_out: &mut bo,
                    },
                )
                .expect("lookup surface");
                assert_eq!(so[0], surf_id as u64);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(fb.vbl_count() >= 1);
}
