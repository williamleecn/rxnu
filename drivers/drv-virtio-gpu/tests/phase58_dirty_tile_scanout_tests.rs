//! Phase LVIII (`M286a`) External Integration Tests:
//! Dirty-Tile `VirtIO-GPU` (`vgpu0`) Bounding-Box Dual-Head Scanout Engine,
//! `dirty_flushes` / `transferred_bytes` / `saved_bytes` Telemetry,
//! and `1,024,000 / 1,024,000` (`1280x800` = `100.0%`) Pixel-Exact `IOSurface` & Host Scanout Parity.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use drv_virtio_gpu::*;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{with_host_frame_arena, PAGE_SIZE};

static ARENA_TEST_SERIAL: Mutex<()> = Mutex::new(());

struct StopOnDrop<'a>(&'a AtomicBool);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedCmd {
    Transfer2D {
        res_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        offset: u64,
    },
    Flush {
        res_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    },
}

struct HostResource2D {
    width: u32,
    backing_sg: Vec<(u64, u32)>,
    pixels: Vec<u8>,
}

impl HostResource2D {
    fn read_guest_bytes(&self, mut guest_off: usize, dst: &mut [u8]) {
        let mut written = 0usize;
        for &(pa, seg_len) in &self.backing_sg {
            let seg = seg_len as usize;
            if guest_off >= seg {
                guest_off -= seg;
                continue;
            }
            let take = (seg - guest_off).min(dst.len() - written);
            let io = IoMem::from_phys_range(pa, seg).expect("valid SG RAM range");
            let mut i = 0usize;
            while i + 4 <= take && ((guest_off + i) & 3) == 0 {
                let w = io.read_u32(guest_off + i).unwrap();
                dst[written + i..written + i + 4].copy_from_slice(&w.to_le_bytes());
                i += 4;
            }
            while i < take {
                dst[written + i] = io.read_u8(guest_off + i).unwrap();
                i += 1;
            }
            written += take;
            guest_off = 0;
            if written == dst.len() {
                break;
            }
        }
    }
}

struct SimulatedHostDisplay {
    width: u32,
    height: u32,
    active_scanout_res: u32,
    resources: BTreeMap<u32, HostResource2D>,
    scanout_bgrx: Vec<u8>,
    commands: Vec<RecordedCmd>,
}

impl SimulatedHostDisplay {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            active_scanout_res: 0,
            resources: BTreeMap::new(),
            scanout_bgrx: vec![0u8; (width as usize) * (height as usize) * 4],
            commands: Vec::new(),
        }
    }

    fn read_scanout_pixel(&self, x: u32, y: u32) -> u32 {
        let off = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        u32::from_le_bytes(self.scanout_bgrx[off..off + 4].try_into().unwrap())
    }
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn run_simulated_virtio_gpu_responder(
    rings: &SimulatedVirtioGpuRings,
    host: &Arc<Mutex<SimulatedHostDisplay>>,
    ready: &AtomicBool,
    stop: &AtomicBool,
) {
    let mut ctrl_used: u16 = 0;
    let mut cursor_used: u16 = 0;
    let ok_resp = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_RESP_OK_NODATA,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    }
    .encode();
    ready.store(true, Ordering::Release);

    while !stop.load(Ordering::Acquire) {
        let ctrl_avail = rings.ctrl_ring_io.read_u16(0x402).unwrap();
        if ctrl_avail != ctrl_used {
            let mut cmd_bytes = Vec::new();
            let mut desc_idx = 0usize;
            loop {
                let d_off = desc_idx * 16;
                let len = rings.ctrl_ring_io.read_u32(d_off + 8).unwrap() as usize;
                let flags = rings.ctrl_ring_io.read_u16(d_off + 12).unwrap();
                let next = rings.ctrl_ring_io.read_u16(d_off + 14).unwrap() as usize;
                if (flags & VRING_DESC_F_WRITE) == 0 {
                    let page_io = &rings.cmd_page_ios[desc_idx];
                    for i in 0..len {
                        cmd_bytes.push(page_io.read_u8(i).unwrap());
                    }
                }
                if (flags & VRING_DESC_F_NEXT) != 0 {
                    desc_idx = next;
                } else {
                    break;
                }
            }

            let hdr = VirtioGpuCtrlHdr::decode(&cmd_bytes).unwrap();
            {
                let mut st = host.lock().unwrap();
                match hdr.cmd_type {
                    VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                        let res_id = le_u32(&cmd_bytes, 24);
                        let width = le_u32(&cmd_bytes, 32);
                        let height = le_u32(&cmd_bytes, 36);
                        st.resources.insert(
                            res_id,
                            HostResource2D {
                                width,
                                backing_sg: Vec::new(),
                                pixels: vec![0u8; (width as usize) * (height as usize) * 4],
                            },
                        );
                    }
                    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                        let res_id = le_u32(&cmd_bytes, 24);
                        let nr_entries = le_u32(&cmd_bytes, 28);
                        let mut sg = Vec::with_capacity(nr_entries as usize);
                        for i in 0..(nr_entries as usize) {
                            let base = 32 + i * 16;
                            sg.push((le_u64(&cmd_bytes, base), le_u32(&cmd_bytes, base + 8)));
                        }
                        if let Some(res) = st.resources.get_mut(&res_id) {
                            res.backing_sg = sg;
                        }
                    }
                    VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                        let x = le_u32(&cmd_bytes, 24);
                        let y = le_u32(&cmd_bytes, 28);
                        let w = le_u32(&cmd_bytes, 32);
                        let h = le_u32(&cmd_bytes, 36);
                        let offset = le_u64(&cmd_bytes, 40);
                        let res_id = le_u32(&cmd_bytes, 48);
                        if let Some(res) = st.resources.get_mut(&res_id) {
                            let stride = (res.width as usize) * 4;
                            let row_bytes = (w as usize) * 4;
                            let mut tmp = vec![0u8; row_bytes];
                            for r in 0..(h as usize) {
                                let g_off = (offset as usize) + r * stride;
                                res.read_guest_bytes(g_off, &mut tmp);
                                let d_off =
                                    ((y as usize + r) * (res.width as usize) + (x as usize)) * 4;
                                if d_off + row_bytes <= res.pixels.len() {
                                    res.pixels[d_off..d_off + row_bytes].copy_from_slice(&tmp);
                                }
                            }
                        }
                        st.commands.push(RecordedCmd::Transfer2D {
                            res_id,
                            x,
                            y,
                            w,
                            h,
                            offset,
                        });
                    }
                    VIRTIO_GPU_CMD_SET_SCANOUT => {
                        st.active_scanout_res = le_u32(&cmd_bytes, 44);
                    }
                    VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                        let x = le_u32(&cmd_bytes, 24);
                        let y = le_u32(&cmd_bytes, 28);
                        let w = le_u32(&cmd_bytes, 32);
                        let h = le_u32(&cmd_bytes, 36);
                        let res_id = le_u32(&cmd_bytes, 40);
                        let disp_w = st.width as usize;
                        let disp_h = st.height as usize;
                        if res_id == st.active_scanout_res {
                            if let Some((rw, rh)) = st
                                .resources
                                .get(&res_id)
                                .map(|r| (r.width as usize, r.pixels.len() / ((r.width as usize) * 4)))
                            {
                                let copy_w = (w as usize)
                                    .min(disp_w.saturating_sub(x as usize))
                                    .min(rw.saturating_sub(x as usize));
                                let copy_h = (h as usize)
                                    .min(disp_h.saturating_sub(y as usize))
                                    .min(rh.saturating_sub(y as usize));
                                let mut row_tmp = vec![0u8; copy_w * 4];
                                for r in 0..copy_h {
                                    let s_off = ((y as usize + r) * rw + (x as usize)) * 4;
                                    let d_off = ((y as usize + r) * disp_w + (x as usize)) * 4;
                                    row_tmp.copy_from_slice(
                                        &st.resources[&res_id].pixels[s_off..s_off + copy_w * 4],
                                    );
                                    st.scanout_bgrx[d_off..d_off + copy_w * 4]
                                        .copy_from_slice(&row_tmp);
                                }
                            }
                        }
                        st.commands.push(RecordedCmd::Flush {
                            res_id,
                            x,
                            y,
                            w,
                            h,
                        });
                    }
                    VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                        let res_id = le_u32(&cmd_bytes, 24);
                        st.resources.remove(&res_id);
                    }
                    _ => {}
                }
            }
            for (i, &b) in ok_resp.iter().enumerate() {
                rings.resp_io.write_u8(i, b).unwrap();
            }
            ctrl_used = ctrl_used.wrapping_add(1);
            rings.ctrl_ring_io.write_u16(0x802, ctrl_used).unwrap();
            continue;
        }

        let cur_avail = rings.cursor_ring_io.read_u16(0x402).unwrap();
        if cur_avail != cursor_used {
            cursor_used = cursor_used.wrapping_add(1);
            rings.cursor_ring_io.write_u16(0x802, cursor_used).unwrap();
            continue;
        }
        std::hint::spin_loop();
    }
}

fn fill_iomem_rect_u32(vram: &IoMem, pps: u32, x: u32, y: u32, w: u32, h: u32, px: u32) {
    let row = vec![px; w as usize];
    for ry in y..(y + h) {
        let off = ((ry as usize) * (pps as usize) + (x as usize)) * 4;
        vram.write_u32_slice(off, &row).unwrap();
    }
}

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

            // 1. Paint non-uniform base desktop across all 1,024,000 pixels (gradient + menu bar + window + dock)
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

            // Initial full-frame sync
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());
            let tel0 = rings.gpu.telemetry();
            assert_eq!(tel0.dirty_flushes, 0);
            assert_eq!(tel0.transferred_bytes, 4_096_000);
            assert_eq!(tel0.saved_bytes, 0);

            // 2. Two small distant dirty spots: cursor 16x20 at (40, 120) & clock 52x14 at (1210, 14)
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
            let expected_dirty_bytes = (52u64 * 14 + 16 * 20) * 4; // 4,192 bytes
            let expected_saved_bytes = full_frame_bytes - expected_dirty_bytes; // 4,091,808 bytes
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

            // 3. Multiple incremental updates (same-band distant updates, odd x/w boundaries, corners)
            fill_iomem_rect_u32(&gop_vram, 1280, 41, 16, 15, 11, rgbx(0xE7, 0x4C, 0x3C));
            fill_iomem_rect_u32(&gop_vram, 1280, 613, 399, 77, 43, rgbx(0x2E, 0xCC, 0x71));
            fill_iomem_rect_u32(&gop_vram, 1280, 0, 0, 3, 3, rgbx(0x9B, 0x59, 0xB6));
            fill_iomem_rect_u32(&gop_vram, 1280, 1277, 797, 3, 3, rgbx(0xF1, 0xC4, 0x0F));
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());

            fill_iomem_rect_u32(&gop_vram, 1280, 350, 730, 48, 48, rgbx(0x34, 0x98, 0xDB));
            fill_iomem_rect_u32(&gop_vram, 1280, 910, 730, 48, 48, rgbx(0x1A, 0xBC, 0x9C));
            assert!(mirror.sync_now(&gop_vram, fb_info, dims, false).unwrap());

            // 4. Identical-frame zero-flush no-op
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

            // 5. Exhaustive 1,024,000 / 1,024,000 (100.0%) pixel-exact parity across IOSurface pages & Host Display!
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
