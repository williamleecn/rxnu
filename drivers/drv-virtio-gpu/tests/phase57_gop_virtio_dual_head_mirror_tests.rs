//! Phase LVII (`M281a`, `v56.0.0` GA) External Integration Tests:
//! Dual-Head `AppleGOPFramebuffer@0` -> `VirtIO-GPU` Live `1280x800` `B8G8R8X8_UNORM` Scanout Mirror,
//! CLI Self-Test Gate, Adaptive `20 Hz / 5 Hz` VBlank Throttling, & Synchronous Sub-Tick Flush.

#![forbid(unsafe_code)]

#[path = "support/phase57_sim_p64.rs"]
mod phase57_sim_p64;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use drv_virtio_gpu::*;
use phase57_sim_p64::*;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{with_host_frame_arena, PAGE_SIZE};

static ARENA_TEST_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn test_phase57_dual_head_1280x800_1000_page_mirror_cli_gate_throttling_and_subtick_sync() {
    let _lock = ARENA_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    with_host_frame_arena(2400, || {
        let rings = SimulatedVirtioGpuRings::new(1280, 800).unwrap();
        let host = Arc::new(Mutex::new(SimulatedHostDisplay::new(1280, 800)));
        let ready = AtomicBool::new(false);
        let stop = AtomicBool::new(false);

        thread::scope(|s| {
            let responder =
                s.spawn(|| run_simulated_virtio_gpu_responder(&rings, &host, &ready, &stop));
            let _stop_guard = StopOnDrop(&stop);
            while !ready.load(Ordering::Acquire) {
                thread::yield_now();
            }

            let svc = IoSurfaceRootService::new();
            svc.bind_virtio_gpu(Arc::clone(&rings.gpu));

            let (front_id, _, _, _) =
                svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
            let (back_id, _, _, _) =
                svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
            assert_eq!((front_id, back_id), (1, 2));
            svc.fill_surface_solid_bgra(front_id, 0xFF00_D4AA).unwrap();
            svc.present_surface_to_scanout(front_id).unwrap();
            svc.fill_surface_solid_bgra(back_id, 0xFF14_2038).unwrap();
            svc.fill_surface_rect_bgra(back_id, 16, 16, 32, 32, 0xFF40_E0D0).unwrap();
            svc.present_surface_damage_rect(back_id, 16, 16, 32, 32).unwrap();
            svc.install_hardware_cursor(640, 400, 1, 1).unwrap();
            svc.move_hardware_cursor(720, 460).unwrap();

            let mirror = VirtioGopScanoutMirror::new(svc.clone(), Some(Arc::clone(&rings.gpu)));

            assert_eq!(mirror.mirror_surface_id(), 0);
            assert_eq!(mirror.telemetry().full_syncs, 0);
            let cli_tel = rings.gpu.telemetry();
            assert_eq!(cli_tel.active_resource_id, 2);
            assert_eq!(cli_tel.cursor_resource_id, VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID);
            assert_eq!((cli_tel.cursor_x, cli_tel.cursor_y), (720, 460));

            let gop_bytes = 1280 * 800 * 4;
            assert_eq!(gop_bytes / PAGE_SIZE, 1_000);
            let gop_vram = IoMem::alloc_simulated(gop_bytes).unwrap();
            let fb_info = FramebufferInfo {
                phys_addr: 0xC000_0000,
                size_bytes: gop_bytes as u64,
                width: 1280,
                height: 800,
                pixels_per_scanline: 1280,
                format: PixelFormat::Rgbx8888,
            };
            let dims = (1280u32, 800u32, 1280u32);

            let rgbx = |r: u8, g: u8, b: u8| u32::from_le_bytes([r, g, b, 0xFF]);
            let bgrx = |r: u8, g: u8, b: u8| u32::from_le_bytes([b, g, r, 0xFF]);
            fill_iomem_rect_u32(&gop_vram, 1280, 0, 0, 1280, 800, rgbx(0x1E, 0x3A, 0x6E));
            fill_iomem_rect_u32(&gop_vram, 1280, 0, 0, 1280, 24, rgbx(0xEC, 0xEE, 0xF4));
            fill_iomem_rect_u32(&gop_vram, 1280, 320, 180, 640, 420, rgbx(0xFA, 0xFA, 0xFC));
            fill_iomem_rect_u32(&gop_vram, 1280, 240, 720, 800, 68, rgbx(0x34, 0x49, 0x5E));

            mirror.on_gop_vblank(&gop_vram, fb_info, dims, 1, 0);

            let m_tel = mirror.telemetry();
            assert_eq!(m_tel.surface_id, 3);
            assert_eq!(m_tel.dims, (1280, 800));
            assert_eq!(m_tel.page_count, 1_000);
            assert_eq!(m_tel.full_syncs, 1);
            assert_eq!(m_tel.dirty_pages_copied, 1_000);

            let gpu_tel = rings.gpu.telemetry();
            assert_eq!(gpu_tel.active_resource_id, 3);
            assert_eq!(gpu_tel.cursor_resource_id, 0);

            {
                let st = host.lock().unwrap();
                assert_eq!(st.active_cursor_res, 0);
                assert!(!st.resources.contains_key(&1));
                assert!(!st.resources.contains_key(&2));
                assert!(st.commands.contains(&RecordedGpuCmd::Create2D {
                    res_id: 3,
                    format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                    width: 1280,
                    height: 800,
                }));
                assert_eq!(st.read_scanout_pixel(10, 10), bgrx(0xEC, 0xEE, 0xF4));
                assert_eq!(st.read_scanout_pixel(500, 300), bgrx(0xFA, 0xFA, 0xFC));
                assert_eq!(st.read_scanout_pixel(640, 750), bgrx(0x34, 0x49, 0x5E));
                assert_eq!(st.read_scanout_pixel(1279, 799), bgrx(0x1E, 0x3A, 0x6E));
            }

            let cmds_after_full = rings.gpu.telemetry().controlq_commands;
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, 2, 0);
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, 3, 0);
            assert_eq!(mirror.telemetry().throttled_vblanks, 2);
            assert_eq!(rings.gpu.telemetry().controlq_commands, cmds_after_full);

            fill_iomem_rect_u32(&gop_vram, 1280, 1180, 4, 64, 16, rgbx(0xFF, 0xD7, 0x00));
            fill_iomem_rect_u32(&gop_vram, 1280, 600, 736, 24, 24, rgbx(0xFF, 0x3B, 0x30));
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, 4, 0);

            let m_inc = mirror.telemetry();
            assert_eq!(m_inc.incremental_flushes, 1);
            assert_eq!(m_inc.last_dirty_rects.len(), 2);
            assert!(m_inc.last_dirty_rects.len() <= GOP_MIRROR_MAX_DAMAGE_RECTS);
            {
                let st = host.lock().unwrap();
                assert_eq!(st.read_scanout_pixel(1200, 10), bgrx(0xFF, 0xD7, 0x00));
                assert_eq!(st.read_scanout_pixel(610, 744), bgrx(0xFF, 0x3B, 0x30));
            }

            let cmds_after_inc = rings.gpu.telemetry().controlq_commands;
            let mut vbl = 4u64;
            for _ in 0..8 {
                vbl += GOP_MIRROR_ACTIVE_VBL_STRIDE;
                mirror.on_gop_vblank(&gop_vram, fb_info, dims, vbl, 0);
            }
            assert_eq!(rings.gpu.telemetry().controlq_commands, cmds_after_inc);
            assert_eq!(mirror.telemetry().static_syncs, 8);
            assert_eq!(mirror.telemetry().current_vbl_stride, GOP_MIRROR_IDLE_VBL_STRIDE);

            mirror.on_gop_vblank(&gop_vram, fb_info, dims, vbl + 3, 0);
            assert_eq!(mirror.telemetry().static_syncs, 8);

            fill_iomem_rect_u32(&gop_vram, 1280, 800, 450, 12, 16, rgbx(0xFF, 0xFF, 0xFF));
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, vbl + 3, 1);
            assert_eq!(mirror.telemetry().incremental_flushes, 2);
            assert_eq!(mirror.telemetry().current_vbl_stride, GOP_MIRROR_ACTIVE_VBL_STRIDE);
            assert_eq!(
                host.lock().unwrap().read_scanout_pixel(804, 454),
                bgrx(0xFF, 0xFF, 0xFF)
            );

            fill_iomem_rect_u32(&gop_vram, 1280, 100, 260, 40, 30, rgbx(0x2E, 0xCC, 0x71));
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, vbl + 4, 1);
            assert_eq!(
                host.lock().unwrap().read_scanout_pixel(110, 270),
                bgrx(0x1E, 0x3A, 0x6E)
            );
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());
            assert_eq!(
                host.lock().unwrap().read_scanout_pixel(110, 270),
                bgrx(0x2E, 0xCC, 0x71)
            );

            stop.store(true, Ordering::Release);
            responder.join().unwrap();
        });
    });
}
