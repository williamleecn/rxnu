//! Phase LVII (`M281a`, `v56.0.0` GA) External Integration Tests:
//! Dual-Head `AppleGOPFramebuffer@0` -> `VirtIO-GPU` Live `1280x800` `B8G8R8X8_UNORM` Scanout Mirror,
//! `IoMem::diff_and_copy_page_to_ram_u64` (`Bgrx8888` & `Rgbx8888`), Tear-Free `TRANSFER_TO_HOST_2D`
//! Before `SET_SCANOUT` Ordering, Adaptive `20 Hz / 5 Hz` VBlank Throttling, & Synchronous Sub-Tick Flush.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use drv_virtio_gpu::*;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::{swap_rb_lanes_u64, IoMem};
use rxnu_hal::mm::{with_host_frame_arena, PAGE_SIZE};
use rxnu_hal::HalError;

static ARENA_TEST_SERIAL: Mutex<()> = Mutex::new(());

struct StopOnDrop<'a>(&'a AtomicBool);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedGpuCmd {
    Create2D { res_id: u32, format: u32, width: u32, height: u32 },
    AttachBacking { res_id: u32, nr_entries: u32, total_bytes: usize },
    Transfer2D { res_id: u32, x: u32, y: u32, w: u32, h: u32, offset: u64 },
    SetScanout { scanout_id: u32, res_id: u32, w: u32, h: u32, sample_px_at_switch: u32 },
    Flush { res_id: u32, x: u32, y: u32, w: u32, h: u32 },
    Unref { res_id: u32 },
    UpdateCursor { cmd_type: u32, res_id: u32, x: u32, y: u32 },
}

struct HostResource2D {
    width: u32,
    height: u32,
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
    active_cursor_res: u32,
    resources: BTreeMap<u32, HostResource2D>,
    scanout_bgrx: Vec<u8>,
    commands: Vec<RecordedGpuCmd>,
}

impl SimulatedHostDisplay {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            active_scanout_res: 0,
            active_cursor_res: 0,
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
                        let format = le_u32(&cmd_bytes, 28);
                        let width = le_u32(&cmd_bytes, 32);
                        let height = le_u32(&cmd_bytes, 36);
                        st.resources.insert(
                            res_id,
                            HostResource2D {
                                width,
                                height,
                                backing_sg: Vec::new(),
                                pixels: vec![0u8; (width as usize) * (height as usize) * 4],
                            },
                        );
                        st.commands.push(RecordedGpuCmd::Create2D { res_id, format, width, height });
                    }
                    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                        let res_id = le_u32(&cmd_bytes, 24);
                        let nr_entries = le_u32(&cmd_bytes, 28);
                        let mut sg = Vec::with_capacity(nr_entries as usize);
                        let mut total_bytes = 0usize;
                        for i in 0..(nr_entries as usize) {
                            let base = 32 + i * 16;
                            let pa = le_u64(&cmd_bytes, base);
                            let blen = le_u32(&cmd_bytes, base + 8);
                            total_bytes += blen as usize;
                            sg.push((pa, blen));
                        }
                        if let Some(res) = st.resources.get_mut(&res_id) {
                            res.backing_sg = sg;
                        }
                        st.commands.push(RecordedGpuCmd::AttachBacking {
                            res_id,
                            nr_entries,
                            total_bytes,
                        });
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
                                let d_off = ((y as usize + r) * (res.width as usize) + (x as usize)) * 4;
                                if d_off + row_bytes <= res.pixels.len() {
                                    res.pixels[d_off..d_off + row_bytes].copy_from_slice(&tmp);
                                }
                            }
                        }
                        st.commands.push(RecordedGpuCmd::Transfer2D { res_id, x, y, w, h, offset });
                    }
                    VIRTIO_GPU_CMD_SET_SCANOUT => {
                        let w = le_u32(&cmd_bytes, 32);
                        let h = le_u32(&cmd_bytes, 36);
                        let scanout_id = le_u32(&cmd_bytes, 40);
                        let res_id = le_u32(&cmd_bytes, 44);
                        st.active_scanout_res = res_id;
                        let sample_px_at_switch = st
                            .resources
                            .get(&res_id)
                            .and_then(|r| {
                                let probe_off = ((4.min(r.height.saturating_sub(1)) as usize)
                                    * (r.width as usize)
                                    + (4.min(r.width.saturating_sub(1)) as usize))
                                    * 4;
                                r.pixels
                                    .get(probe_off..probe_off + 4)
                                    .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                            })
                            .unwrap_or(0);
                        st.commands.push(RecordedGpuCmd::SetScanout {
                            scanout_id,
                            res_id,
                            w,
                            h,
                            sample_px_at_switch,
                        });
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
                                .map(|r| (r.width as usize, r.height as usize))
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
                        st.commands.push(RecordedGpuCmd::Flush { res_id, x, y, w, h });
                    }
                    VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                        let res_id = le_u32(&cmd_bytes, 24);
                        st.resources.remove(&res_id);
                        st.commands.push(RecordedGpuCmd::Unref { res_id });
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
            let mut raw = [0u8; VIRTIO_GPU_CURSOR_CMD_LEN];
            for (i, slot) in raw.iter_mut().enumerate() {
                *slot = rings.cursor_cmd_io.read_u8(i).unwrap();
            }
            let dec = VirtioGpuUpdateCursor::decode(&raw).unwrap();
            {
                let mut st = host.lock().unwrap();
                if dec.hdr.cmd_type == VIRTIO_GPU_CMD_UPDATE_CURSOR {
                    st.active_cursor_res = dec.resource_id;
                }
                st.commands.push(RecordedGpuCmd::UpdateCursor {
                    cmd_type: dec.hdr.cmd_type,
                    res_id: dec.resource_id,
                    x: dec.pos.x,
                    y: dec.pos.y,
                });
            }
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
fn test_phase57_iomem_diff_and_copy_page_to_ram_u64_bgrx_rgbx_and_guards() {
    let gop = IoMem::alloc_simulated(2 * PAGE_SIZE).unwrap();
    let dst = IoMem::alloc_simulated(PAGE_SIZE).unwrap();

    for idx in 0..512usize {
        let w = ((idx as u64 + 1) * 0x0001_0002_0003_0004) | 0xFF00_0000_FF00_0000;
        gop.write_u64(PAGE_SIZE + idx * 8, w).unwrap();
    }

    gop.copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888).unwrap();
    let mut changed = Vec::new();
    let any = gop
        .diff_and_copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888, |idx| {
            changed.push(idx);
        })
        .unwrap();
    assert!(!any);
    assert!(changed.is_empty());

    gop.write_u64(PAGE_SIZE + 7 * 8, 0xFF11_2233_FF44_5566).unwrap();
    gop.write_u64(PAGE_SIZE + 511 * 8, 0xFFAA_BBCC_FFDD_EE99).unwrap();
    let any2 = gop
        .diff_and_copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888, |idx| {
            changed.push(idx);
        })
        .unwrap();
    assert!(any2);
    assert_eq!(changed, vec![7, 511]);
    assert_eq!(dst.read_u64(7 * 8).unwrap(), 0xFF11_2233_FF44_5566);
    assert_eq!(dst.read_u64(511 * 8).unwrap(), 0xFFAA_BBCC_FFDD_EE99);

    let rgbx_px0 = u32::from_le_bytes([0xE0, 0x40, 0x18, 0xFF]);
    let rgbx_px1 = u32::from_le_bytes([0x12, 0x9A, 0xF4, 0xFF]);
    let expected_bgrx0 = u32::from_le_bytes([0x18, 0x40, 0xE0, 0xFF]);
    let expected_bgrx1 = u32::from_le_bytes([0xF4, 0x9A, 0x12, 0xFF]);
    let packed_rgbx = ((rgbx_px1 as u64) << 32) | (rgbx_px0 as u64);
    let expected_packed_bgrx = ((expected_bgrx1 as u64) << 32) | (expected_bgrx0 as u64);
    assert_eq!(swap_rb_lanes_u64(packed_rgbx), expected_packed_bgrx);

    gop.write_u64(0, packed_rgbx).unwrap();
    let mut rgbx_changed = Vec::new();
    assert!(gop
        .diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Rgbx8888, |idx| {
            rgbx_changed.push(idx);
        })
        .unwrap());
    assert!(rgbx_changed.contains(&0));
    assert_eq!(dst.read_u32(0).unwrap(), expected_bgrx0);
    assert_eq!(dst.read_u32(4).unwrap(), expected_bgrx1);

    let mut rgbx_second = Vec::new();
    assert!(
        !gop.diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Rgbx8888, |idx| {
            rgbx_second.push(idx);
        })
        .unwrap()
    );
    assert!(rgbx_second.is_empty());

    assert_eq!(
        gop.diff_and_copy_page_to_ram_u64(4, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::MisalignedAccess)
    );
    assert_eq!(
        gop.diff_and_copy_page_to_ram_u64(PAGE_SIZE + 8, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::OutOfBounds)
    );
    assert_eq!(
        dst.diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::InvalidArgument)
    );
}

#[test]
fn test_phase57_present_iosurface_damage_rects_transfers_before_set_scanout_and_flush() {
    let _lock = ARENA_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    with_host_frame_arena(128, || {
        let rings = SimulatedVirtioGpuRings::new(64, 64).unwrap();
        let host = Arc::new(Mutex::new(SimulatedHostDisplay::new(64, 64)));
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

            let (s1, _, _, _) = svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
            let (s2, _, _, _) = svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
            svc.fill_surface_solid_bgra(s1, 0xFF11_1111).unwrap();
            svc.present_surface_to_scanout(s1).unwrap();

            let start_cmd_idx = host.lock().unwrap().commands.len();
            let teal = 0xFF40_E0D0u32;
            let coral = 0xFF50_7FFF;
            svc.fill_surface_rect_bgra(s2, 0, 0, 16, 16, teal).unwrap();
            svc.fill_surface_rect_bgra(s2, 32, 32, 16, 16, coral).unwrap();
            svc.present_surface_damage_rects(s2, &[(0, 0, 16, 16), (32, 32, 16, 16)])
                .unwrap();

            stop.store(true, Ordering::Release);
            responder.join().unwrap();

            let st = host.lock().unwrap();
            let slice = &st.commands[start_cmd_idx..];
            let first_xfer = slice
                .iter()
                .position(|c| matches!(c, RecordedGpuCmd::Transfer2D { res_id: 2, .. }))
                .expect("TRANSFER_TO_HOST_2D for s2");
            let last_xfer = slice
                .iter()
                .rposition(|c| matches!(c, RecordedGpuCmd::Transfer2D { res_id: 2, .. }))
                .unwrap();
            let scanout_pos = slice
                .iter()
                .position(|c| matches!(c, RecordedGpuCmd::SetScanout { res_id: 2, .. }))
                .expect("SET_SCANOUT for s2");
            let first_flush = slice
                .iter()
                .position(|c| matches!(c, RecordedGpuCmd::Flush { res_id: 2, .. }))
                .expect("RESOURCE_FLUSH for s2");

            assert!(
                first_xfer < scanout_pos && last_xfer < scanout_pos && scanout_pos < first_flush,
                "TRANSFER_TO_HOST_2D must execute BEFORE SET_SCANOUT and BEFORE RESOURCE_FLUSH: {:?}",
                slice
            );
            if let RecordedGpuCmd::SetScanout { sample_px_at_switch, .. } = slice[scanout_pos] {
                assert_eq!(sample_px_at_switch, teal);
            } else {
                panic!("expected SetScanout");
            }
            assert_eq!(st.read_scanout_pixel(4, 4), teal);
            assert_eq!(st.read_scanout_pixel(40, 40), coral);
        });
    });
}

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

            // 1. Reproduce production `gpu_hid_boot.rs` CLI boot self-test (`64x64` surfaces 1 & 2 + cursor)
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

            // Verify CLI mode state BEFORE WindowServer maps GOP VRAM
            assert_eq!(mirror.mirror_surface_id(), 0);
            assert_eq!(mirror.telemetry().full_syncs, 0);
            let cli_tel = rings.gpu.telemetry();
            assert_eq!(cli_tel.active_resource_id, 2);
            assert_eq!(cli_tel.cursor_resource_id, VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID);
            assert_eq!((cli_tel.cursor_x, cli_tel.cursor_y), (720, 460));

            // 2. Simulate `1280x800x4` (`1,000` 4 KiB pages) UEFI GOP BAR0 VRAM in `Rgbx8888` format!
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

            // WindowServer maps VRAM -> first VBlank triggers initial 1,000-page takeover!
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

            // 3. Active throttling (`GOP_MIRROR_ACTIVE_VBL_STRIDE = 3`): VBL 2 and 3 throttle!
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

            // 4. Static desktop frames emit 0 VirtIO-GPU commands and relax to `GOP_MIRROR_IDLE_VBL_STRIDE = 12`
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

            // Software cursor blits and bumps `cursor_dirty_seq = 1` -> wakes immediately at stride 3!
            fill_iomem_rect_u32(&gop_vram, 1280, 800, 450, 12, 16, rgbx(0xFF, 0xFF, 0xFF));
            mirror.on_gop_vblank(&gop_vram, fb_info, dims, vbl + 3, 1);
            assert_eq!(mirror.telemetry().incremental_flushes, 2);
            assert_eq!(mirror.telemetry().current_vbl_stride, GOP_MIRROR_ACTIVE_VBL_STRIDE);
            assert_eq!(
                host.lock().unwrap().read_scanout_pixel(804, 454),
                bgrx(0xFF, 0xFF, 0xFF)
            );

            // 5. Sub-tick pixel write flushed synchronously via `mirror.sync_now(..., false)`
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
