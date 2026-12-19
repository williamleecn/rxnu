//! Phase LVIII (`M286a`) External Integration Tests:
//! Dirty-Tile `VirtIO-GPU` (`vgpu0`) Bounding-Box Dual-Head Scanout Engine,
//! `dirty_flushes` / `transferred_bytes` / `saved_bytes` Telemetry,
//! and `1,024,000 / 1,024,000` (`1280x800` = `100.0%`) Pixel-Exact `IOSurface` & Host Scanout Parity.

#![forbid(unsafe_code)]

#[path = "support/phase58_sim_p64.rs"]
mod phase58_sim_p64;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use drv_virtio_gpu::*;
use phase58_sim_p64::*;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{with_host_frame_arena, PAGE_SIZE};

static ARENA_TEST_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn test_phase58_dual_head_1280x800_two_distant_spots_saved_bytes_and_1024000_pixel_exact_parity() {
    let _lock = ARENA_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    with_host_frame_arena(2400, || {
        let rings = SimulatedVirtioGpuRings::new(1280, 800).unwrap();
        let host = Arc::new(Mutex::new(SimulatedHostDisplay::new(1280, 800)));
        let ready = AtomicBool::new(false);
        let stop = AtomicBool::new(false);

        thread::scope(|s| {
            let _responder =
                s.spawn(|| run_simulated_virtio_gpu_responder(&rings, &host, &ready, &stop));
            let _stop_guard = StopOnDrop(&stop);
            while !ready.load(Ordering::Acquire) {
                thread::yield_now();
            }

            let svc = IoSurfaceRootService::new();
            let mirror = VirtioGopScanoutMirror::new(svc.clone(), Some(Arc::clone(&rings.gpu)));

            let gop_bytes = 1280 * 800 * 4;
            let full_frame_bytes = gop_bytes as u64;
            assert_eq!(full_frame_bytes, 4_096_000);
            let gop_vram = IoMem::alloc_simulated(gop_bytes).unwrap();
            let fb_info = FramebufferInfo {
                phys_addr: 0xC000_0000,
                size_bytes: full_frame_bytes,
                width: 1280,
                height: 800,
                pixels_per_scanline: 1280,
                format: PixelFormat::Rgbx8888,
            };
            let dims = (1280u32, 800u32, 1280u32);
            let rgbx = |r: u8, g: u8, b: u8| u32::from_le_bytes([r, g, b, 0xFF]);

            let mut row_buf = vec![0u32; 1280];
            for y in 0..800u32 {
                for x in 0..1280u32 {
                    let r = ((x * 3 + y * 5) & 0xFF) as u8;
                    let g = ((x * 7 + y * 11 + 0x35) & 0xFF) as u8;
                    let b = ((x ^ y) & 0xFF) as u8;
                    row_buf[x as usize] = rgbx(r, g, b);
                }
                gop_vram
                    .write_u32_slice((y as usize) * 1280 * 4, &row_buf)
                    .unwrap();
            }
            fill_iomem_rect_u32(&gop_vram, 1280, 0, 0, 1280, 28, rgbx(0xEC, 0xEE, 0xF5));
            fill_iomem_rect_u32(&gop_vram, 1280, 220, 110, 840, 520, rgbx(0xF9, 0xFA, 0xFC));
            fill_iomem_rect_u32(&gop_vram, 1280, 280, 724, 720, 64, rgbx(0x2C, 0x3E, 0x50));

            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());
            let tel0 = rings.gpu.telemetry();
            assert_eq!(tel0.dirty_flushes, 0);
            assert_eq!(tel0.transferred_bytes, 4_096_000);
            assert_eq!(tel0.saved_bytes, 0);

            let sid = mirror.mirror_surface_id();
            let cmd_mark = host.lock().unwrap().commands.len();
            fill_iomem_rect_u32(&gop_vram, 1280, 40, 120, 16, 20, rgbx(0xFF, 0xFF, 0xFF));
            fill_iomem_rect_u32(&gop_vram, 1280, 1210, 14, 52, 14, rgbx(0x18, 0x24, 0x36));
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());

            let m_tel1 = mirror.telemetry();
            let g_tel1 = rings.gpu.telemetry();
            assert_eq!(m_tel1.last_dirty_rects.len(), 2);
            assert_eq!(
                m_tel1.last_dirty_rects,
                vec![(1210, 14, 52, 14), (40, 120, 16, 20)]
            );
            for &(_, _, rw, _) in &m_tel1.last_dirty_rects {
                assert!(rw < 100, "dirty rect must be tight, not a 1280px band");
            }
            let expected_dirty_bytes = (52u64 * 14 + 16 * 20) * 4;
            let expected_saved_bytes = full_frame_bytes - expected_dirty_bytes;
            assert_eq!(g_tel1.dirty_flushes, 1);
            assert_eq!(m_tel1.dirty_flushes, 1);
            assert!(g_tel1.saved_bytes > 3_800_000);
            assert_eq!(g_tel1.saved_bytes, expected_saved_bytes);
            assert_eq!(m_tel1.saved_bytes, expected_saved_bytes);
            assert_eq!(
                g_tel1.transferred_bytes,
                full_frame_bytes + expected_dirty_bytes
            );

            {
                let st = host.lock().unwrap();
                assert_eq!(
                    &st.commands[cmd_mark..],
                    &[
                        RecordedCmd::Transfer2D {
                            res_id: sid,
                            x: 1210,
                            y: 14,
                            w: 52,
                            h: 14,
                            offset: compute_damage_rect_byte_offset(5120, 1210, 14),
                        },
                        RecordedCmd::Transfer2D {
                            res_id: sid,
                            x: 40,
                            y: 120,
                            w: 16,
                            h: 20,
                            offset: compute_damage_rect_byte_offset(5120, 40, 120),
                        },
                        RecordedCmd::Flush {
                            res_id: sid,
                            x: 1210,
                            y: 14,
                            w: 52,
                            h: 14,
                        },
                        RecordedCmd::Flush {
                            res_id: sid,
                            x: 40,
                            y: 120,
                            w: 16,
                            h: 20,
                        },
                    ]
                );
            }

            fill_iomem_rect_u32(&gop_vram, 1280, 41, 16, 15, 11, rgbx(0xE7, 0x4C, 0x3C));
            fill_iomem_rect_u32(&gop_vram, 1280, 613, 399, 77, 43, rgbx(0x2E, 0xCC, 0x71));
            fill_iomem_rect_u32(&gop_vram, 1280, 0, 0, 3, 3, rgbx(0x9B, 0x59, 0xB6));
            fill_iomem_rect_u32(&gop_vram, 1280, 1277, 797, 3, 3, rgbx(0xF1, 0xC4, 0x0F));
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());

            fill_iomem_rect_u32(&gop_vram, 1280, 350, 730, 48, 48, rgbx(0x34, 0x98, 0xDB));
            fill_iomem_rect_u32(&gop_vram, 1280, 910, 730, 48, 48, rgbx(0x1A, 0xBC, 0x9C));
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());

            let before_noop_gpu = rings.gpu.telemetry();
            let before_noop_mir = mirror.telemetry();
            assert!(!mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());
            let after_noop_gpu = rings.gpu.telemetry();
            let after_noop_mir = mirror.telemetry();
            assert_eq!(after_noop_mir.static_syncs, before_noop_mir.static_syncs + 1);
            assert_eq!(
                after_noop_gpu.controlq_commands,
                before_noop_gpu.controlq_commands
            );
            assert_eq!(after_noop_gpu.dirty_flushes, before_noop_gpu.dirty_flushes);
            assert_eq!(
                after_noop_gpu.transferred_bytes,
                before_noop_gpu.transferred_bytes
            );
            assert_eq!(after_noop_gpu.saved_bytes, before_noop_gpu.saved_bytes);

            let (phys_addrs, sw, sh, sstride, has_live) = svc.surface_backing_info(sid).unwrap();
            assert!(has_live);
            assert_eq!((sw, sh, sstride), (1280, 800, 5120));
            let surf_pages: Vec<IoMem> = phys_addrs
                .iter()
                .map(|&pa| IoMem::from_phys_range(pa, PAGE_SIZE).unwrap())
                .collect();

            let st = host.lock().unwrap();
            let mut gop_row = vec![0u32; 1280];
            let mut surf_matched_pixels: usize = 0;
            let mut host_matched_pixels: usize = 0;

            for y in 0..800usize {
                gop_vram
                    .read_u32_slice(y * 1280 * 4, &mut gop_row)
                    .unwrap();
                let expected_row_hash =
                    IoMem::hash_ram_scanline_u64(&surf_pages, y * 5120, 1280).unwrap();
                assert_eq!(mirror.scanline_hash(y as u32), Some(expected_row_hash));

                for (x, &raw_rgbx) in gop_row.iter().enumerate() {
                    let [r, g, b, a] = raw_rgbx.to_le_bytes();
                    let expected_bgrx = u32::from_le_bytes([b, g, r, a]);
                    let byte_off = y * 5120 + x * 4;
                    let iosurf_px = surf_pages[byte_off / PAGE_SIZE]
                        .read_u32(byte_off % PAGE_SIZE)
                        .unwrap();
                    if iosurf_px == expected_bgrx {
                        surf_matched_pixels += 1;
                    }
                    if st.read_scanout_pixel(x as u32, y as u32) == expected_bgrx {
                        host_matched_pixels += 1;
                    }
                }
            }
            assert_eq!(surf_matched_pixels, 1_024_000);
            assert_eq!(host_matched_pixels, 1_024_000);
            assert_eq!(
                mirror.read_mirrored_pixel_bgrx(0, 0),
                Some(u32::from_le_bytes([0xB6, 0x59, 0x9B, 0xFF]))
            );
            assert_eq!(
                mirror.read_mirrored_pixel_bgrx(1279, 799),
                Some(u32::from_le_bytes([0x0F, 0xC4, 0xF1, 0xFF]))
            );
        });
    });
}
