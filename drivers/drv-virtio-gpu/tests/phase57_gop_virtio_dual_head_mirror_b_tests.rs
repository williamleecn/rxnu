//! Phase LVII (`M281a`, `v56.0.0` GA) External Integration Tests (Part B):
//! Tear-Free `TRANSFER_TO_HOST_2D` Before `SET_SCANOUT` & `RESOURCE_FLUSH` Ordering on `IOSurfaceRoot`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use drv_virtio_gpu::*;
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::with_host_frame_arena;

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
                        st.commands.push(RecordedGpuCmd::Create2D {
                            res_id,
                            format,
                            width,
                            height,
                        });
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
                                let d_off =
                                    ((y as usize + r) * (res.width as usize) + (x as usize)) * 4;
                                if d_off + row_bytes <= res.pixels.len() {
                                    res.pixels[d_off..d_off + row_bytes].copy_from_slice(&tmp);
                                }
                            }
                        }
                        st.commands.push(RecordedGpuCmd::Transfer2D {
                            res_id,
                            x,
                            y,
                            w,
                            h,
                            offset,
                        });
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
        std::hint::spin_loop();
    }
}

#[test]
fn test_phase57_present_iosurface_damage_rects_transfers_before_set_scanout_and_flush() {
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

            let (s1, _, _, _) =
                svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
            let (s2, _, _, _) =
                svc.create_surface(64, 64, 4, IOSURFACE_PIXEL_FORMAT_BGRA).unwrap();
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
            assert!(!slice.contains(&RecordedGpuCmd::Unref { res_id: 2 }));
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
            if let RecordedGpuCmd::SetScanout {
                sample_px_at_switch,
                ..
            } = slice[scanout_pos]
            {
                assert_eq!(sample_px_at_switch, teal);
            } else {
                panic!("expected SetScanout");
            }
            assert_eq!(st.read_scanout_pixel(4, 4), teal);
            assert_eq!(st.read_scanout_pixel(40, 40), coral);
        });
    });
}
