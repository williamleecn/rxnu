#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct MockFbBackend {
    modes: Vec<DisplayModeDesc>,
    cur_mode: AtomicI32,
    cur_depth: AtomicI32,
    last_cursor_img: IrqSpinLock<Option<(u32, u32, u32, i16, i16, Vec<u8>)>>,
    last_cursor_state: IrqSpinLock<Option<(i32, i32, bool, u32)>>,
    last_gamma: IrqSpinLock<Option<(u32, u32, u32, usize)>>,
    last_clut: IrqSpinLock<Option<(u32, u32, Vec<IoColorEntry>)>>,
    edid: Option<Vec<u8>>,
}

impl MockFbBackend {
    fn new(edid: Option<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            modes: vec![
                DisplayModeDesc::simple_32bpp(1, 1280, 800, 60),
                DisplayModeDesc::simple_32bpp(2, 1920, 1080, 60),
                DisplayModeDesc::simple_32bpp(3, 2560, 1440, 120),
            ],
            cur_mode: AtomicI32::new(1),
            cur_depth: AtomicI32::new(0),
            last_cursor_img: IrqSpinLock::new(None),
            last_cursor_state: IrqSpinLock::new(None),
            last_gamma: IrqSpinLock::new(None),
            last_clut: IrqSpinLock::new(None),
            edid,
        })
    }
}

impl FramebufferBackend for MockFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.modes.clone()
    }
    fn current_mode(&self) -> (i32, i32) {
        (self.cur_mode.load(Ordering::Acquire), self.cur_depth.load(Ordering::Acquire))
    }
    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        let mode = self.modes.iter().find(|m| m.mode_id == mode_id).copied().ok_or(KernReturn::IoBadArgument)?;
        self.cur_mode.store(mode_id, Ordering::Release);
        self.cur_depth.store(depth, Ordering::Release);
        Ok(mode)
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        vec![0xC000_0000, 0xC000_1000, 0xC000_2000, 0xC000_3000]
    }
    fn vram_size_bytes(&self) -> u64 {
        64 * 1024 * 1024
    }
    fn vram_aperture_offset(&self, mode_id: i32) -> u64 {
        (mode_id as u64).saturating_mul(0x1000)
    }
    fn edid_bytes(&self) -> Option<Vec<u8>> {
        self.edid.clone()
    }
    fn set_cursor_image(
        &self,
        frame: u32,
        w: u32,
        h: u32,
        hx: i16,
        hy: i16,
        rgba: &[u8],
    ) -> Result<(), KernReturn> {
        *self.last_cursor_img.lock() = Some((frame, w, h, hx, hy, rgba.to_vec()));
        Ok(())
    }
    fn set_cursor_state(&self, x: i32, y: i32, vis: bool, frame: u32) -> Result<(), KernReturn> {
        *self.last_cursor_state.lock() = Some((x, y, vis, frame));
        Ok(())
    }
    fn set_gamma_table(&self, ch: u32, cnt: u32, w: u32, data: &[u8]) -> Result<(), KernReturn> {
        *self.last_gamma.lock() = Some((ch, cnt, w, data.len()));
        Ok(())
    }
    fn set_clut(&self, start: u32, opts: u32, entries: &[IoColorEntry]) -> Result<(), KernReturn> {
        *self.last_clut.lock() = Some((start, opts, entries.to_vec()));
        Ok(())
    }
    fn extra_properties(&self, out: &mut PropMap) {
        out.insert("AAPL,ig-platform-id", OsValue::Data(vec![0x00, 0x00, 0x1B, 0x59]));
    }
}


fn call_uc(
    uc: &dyn UserClient,
    selector: u32,
    scalars_in: &[u64],
    struct_in: &[u8],
) -> Result<(Vec<u64>, Vec<u8>), KernReturn> {
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in,
        struct_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    dispatch_sync_checked(uc, selector, &mut args)?;
    Ok((scalars_out, struct_out))
}


fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_i32_le(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}


#[test]
fn test_iofb_all_21_selectors_and_wire_layouts() {
    let registry = IoRegistry::new();
    let backend = MockFbBackend::new(None);
    let fb = IoFramebufferService::new(Arc::clone(&backend) as Arc<dyn FramebufferBackend>, 0, &registry);
    let uc = fb
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None)
        .expect("server open");
    assert_eq!(uc.client_class_name(), "IOFramebufferUserClient");

    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 32, 32], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[(6u64 << 16) | 3, 32, 32], &[]).unwrap();
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_CREATE_SHARED_CURSOR, &[99, 32, 32], &[]),
        Err(KernReturn::IoBadArgument)
    );

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, &[], &[]).unwrap().0, vec![3]);
    let mode_ids_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_DISPLAY_MODES, &[], &[]).unwrap().1;
    assert_eq!(mode_ids_raw.len(), 12);
    assert_eq!([read_i32_le(&mode_ids_raw, 0), read_i32_le(&mode_ids_raw, 4), read_i32_le(&mode_ids_raw, 8)], [1, 2, 3]);

    let pix_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_PIXEL_INFORMATION, &[2, 0, 0], &[]).unwrap().1;
    assert_eq!(pix_raw.len(), 172);
    assert_eq!(&pix_raw[0x58..0x58 + IO_32BPP_DIRECT_PIXELS.len()], IO_32BPP_DIRECT_PIXELS.as_bytes());
    let pix = IoPixelInformation::decode(&pix_raw).unwrap();
    assert_eq!((pix.bytes_per_row, pix.bits_per_pixel, pix.pixel_type), (1920 * 4, 32, 2));
    assert_eq!((pix.component_count, pix.bits_per_component), (3, 8));
    assert_eq!(&pix.component_masks[..3], &[0x00FF_0000, 0x0000_FF00, 0x0000_00FF]);

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]).unwrap().0, vec![1, 0]);
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE, &[2, 0], &[]).unwrap();
    assert_eq!(fb.startup_mode(), (2, 0));
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[2u64 | K_IOFB_DISPLAY_MODE_ALIAS_MASK as u64, 0], &[]).unwrap();
    assert_eq!(backend.current_mode(), (2, 0));
    assert_eq!(fb.bounds(), IoGBounds { minx: 0, maxx: 1920, miny: 0, maxy: 1080 });
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_DISPLAY_MODE, &[0, 0], &[]).unwrap();
    assert_eq!(backend.current_mode(), (2, 0));

    let desc_raw = call_uc(uc.as_ref(), K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[2], &[]).unwrap().1;
    assert_eq!(desc_raw.len(), 204);
    let expected_pclk: u64 = (1920 + 160) * (1080 + 45) * 60;
    assert_eq!(read_u64_le(&desc_raw, 84), expected_pclk);
    let desc = IoFbDisplayModeDescription::decode(&desc_raw).unwrap();
    assert_eq!((desc.info.nominal_width, desc.info.nominal_height, desc.info.refresh_rate), (1920, 1080, 60 << 16));
    assert_eq!(desc.detailed.pixel_clock, expected_pclk);

    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_VRAM_MAP_OFFSET, &[2], &[]).unwrap().0, vec![0x2000]);

    let b1 = IoGBounds { minx: 0, maxx: 1920, miny: 0, maxy: 1080 };
    let b2 = IoGBounds { minx: 1920, maxx: 3840, miny: 0, maxy: 1080 };
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &b1.encode()).unwrap();
    assert_eq!((fb.bounds(), fb.secondary_bounds()), (b1, None));
    let mut dbl = Vec::with_capacity(16);
    dbl.extend_from_slice(&b1.encode());
    dbl.extend_from_slice(&b2.encode());
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &dbl).unwrap();
    assert_eq!(fb.secondary_bounds(), Some(b2));

    let cursor_px = vec![0xAAu8; 16 * 16 * 4];
    fb.write_shmem_cursor_frame(1, 16, 16, 4, 5, &cursor_px).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 1, 0], &[]).unwrap();
    let got_cur = backend.last_cursor_img.lock().clone().unwrap();
    assert_eq!((got_cur.0, got_cur.1, got_cur.2, got_cur.3, got_cur.4), (1, 16, 16, 4, 5));
    assert_eq!(got_cur.5, cursor_px);

    let gamma_bytes = vec![0x11u8; 3 * 256 * 2];
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_GAMMA_TABLE, &[3, 256, 10, 0, 1], &gamma_bytes).unwrap();
    assert_eq!(*backend.last_gamma.lock(), Some((3, 256, 10, 1536)));
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_GAMMA_TABLE, &[2, 256, 10, 0, 1], &gamma_bytes),
        Err(KernReturn::IoBadArgument)
    );
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE, &[3, 256, 10], &gamma_bytes).unwrap();
    assert_eq!(fb.hibernate_gamma_len(), 1536);

    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[320, 240, 1], &[]).unwrap();
    assert_eq!(*backend.last_cursor_state.lock(), Some((320, 240, false, 1)));

    call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[0x10, 0, 0], &[]).unwrap();
    assert_eq!(fb.ack_notify_mask(), 0x11);
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, &[1, 2, 3, 4], &[]),
        Err(KernReturn::IoBadArgument)
    );
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_SET_COLOR_CONVERT_TABLE, &[], &[]),
        Err(KernReturn::IoUnsupported)
    );

    let entries = [
        IoColorEntry { index: 0, red: 0xFFFF, green: 0, blue: 0x1234 },
        IoColorEntry { index: 1, red: 0, green: 0xFFFF, blue: 0x5678 },
    ];
    let mut clut_raw = Vec::new();
    for e in &entries {
        clut_raw.extend_from_slice(&e.encode());
    }
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CLUT_WITH_ENTRIES, &[0, 1], &clut_raw).unwrap();
    assert_eq!(backend.last_clut.lock().as_ref().unwrap().2, entries);

    let timing_in = DisplayModeDesc::simple_32bpp(2, 1920, 1080, 60).to_detailed_timing_v2();
    let timing_out = call_uc(uc.as_ref(), K_IOFB_EXT_VALIDATE_DETAILED_TIMING, &[], &timing_in.encode()).unwrap().1;
    assert_eq!(timing_out.len(), 160);
    assert_eq!(IoDetailedTimingV2::decode(&timing_out).unwrap(), timing_in);

    for &attr in &[
        K_IO_ATTR_CRSR, K_IO_ATTR_WSRV, K_IO_ATTR_MIRR, K_IO_ATTR_WSCH, K_IO_ATTR_WSED,
        K_IO_ATTR_WSUP, K_IO_ATTR_GSLR, K_IO_ATTR_GSLG, K_IO_ATTR_GSLB, K_IO_ATTR_SOFT,
        K_IO_ATTR_DSTT, K_IO_ATTR_VRR, K_IO_ATTR_FLGS, K_IO_ATTR_DPLY, K_IO_ATTR_PWRD,
    ] {
        assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[attr as u64], &[]).unwrap().0.len(), 1);
    }
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_ATTRIBUTE, &[K_IO_ATTR_MIRR as u64, 1], &[]).unwrap();
    assert_eq!(call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[K_IO_ATTR_MIRR as u64], &[]).unwrap().0, vec![1]);
    assert_eq!(
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_ATTRIBUTE, &[fourcc(b"zzzz") as u64], &[]),
        Err(KernReturn::IoUnsupported)
    );
    uc.client_close();
}

#[test]
fn test_std_fb_shmem_offsets_and_window_server_resource() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(MockFbBackend::new(None), 0, &registry);
    let uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap();

    assert!(!registry.has_resource("WindowServer"));
    let grant = uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap();
    assert!(grant.writable && !grant.phys_frames.is_empty());
    assert!(registry.has_resource("WindowServer"));

    assert_eq!(uc.client_memory_attrs(K_IOFB_SYSTEM_APERTURE).0, MemCacheMode::WriteCombining);
    assert_eq!(uc.client_memory_attrs(K_IOFB_VRAM_MEMORY).0, MemCacheMode::WriteCombining);
    assert_eq!(uc.client_memory_attrs(K_IOFB_CURSOR_MEMORY).0, MemCacheMode::WriteBack);

    let bounds = IoGBounds { minx: 10, maxx: 1290, miny: 20, maxy: 820 };
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_BOUNDS, &[], &bounds.encode()).unwrap();
    fb.write_shmem_cursor_frame(0, 32, 32, 7, 9, &[0xFE; 32 * 32 * 4]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_NEW_CURSOR, &[0, 0, 0], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[]).unwrap();
    call_uc(uc.as_ref(), K_IOFB_EXT_SET_CURSOR_POSITION, &[111, 222, 0], &[]).unwrap();
    fb.notify_vblank();
    fb.notify_vblank();

    let raw = fb.snapshot_shmem_bytes().expect("shmem");
    // 1-byte `cursorShow` at 8, `cursorObscured` at 9, `shieldFlag` at 10, `shielded` at 11, `cursorLoc` at 28
    assert_eq!((read_i32_le(&raw, 0), read_i32_le(&raw, 4), raw[8] as i8), (0, 0, 1));
    assert_eq!((raw[9], raw[10], raw[11]), (0, 0, 0));
    assert_eq!(
        (i16::from_le_bytes([raw[28], raw[29]]), i16::from_le_bytes([raw[30], raw[31]])),
        (111, 222)
    );
    assert_eq!(IoGBounds::decode(&raw[48..56]).unwrap(), bounds);
    assert!(read_u64_le(&raw, 64) > 0 && read_u64_le(&raw, 72) > 0);
    assert_eq!(read_u32_le(&raw, 80), 2);
    assert_eq!((raw[200], raw[201]), (1, 1));
    assert_eq!((u16::from_le_bytes([raw[204], raw[205]]), u16::from_le_bytes([raw[206], raw[207]])), (32, 32));
    assert_eq!((i16::from_le_bytes([raw[220], raw[221]]), i16::from_le_bytes([raw[222], raw[223]])), (7, 9));
    assert_eq!((STD_FB_SHMEM_CURSOR_OFFSET, raw[236]), (236, 0xFE));
    uc.client_close();
}

#[test]
fn test_iofb_exclusive_lock_and_shared_client() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(MockFbBackend::new(None), 0, &registry);

    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).err(), Some(KernReturn::IoNotOpen));
    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, 9, None).err(), Some(KernReturn::IoBadArgument));

    let server_uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap();
    assert!(fb.is_server_open());
    assert_eq!(
        fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).err(),
        Some(KernReturn::IoExclusiveAccess)
    );

    let shared_uc = fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).unwrap();
    assert_eq!(shared_uc.client_class_name(), "IOFramebufferSharedUserClient");
    assert!(shared_uc.method_table().is_empty());
    assert_eq!(call_uc(shared_uc.as_ref(), K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, &[], &[]), Err(KernReturn::IoUnsupported));
    assert_eq!(shared_uc.client_memory_for_type(K_IOFB_SYSTEM_APERTURE, 0).err(), Some(KernReturn::IoUnsupported));
    assert!(!shared_uc.client_memory_for_type(K_IOFB_CURSOR_MEMORY, 0).unwrap().writable);
    assert!(!shared_uc.client_memory_for_type(K_IOFB_VRAM_MEMORY, 0).unwrap().writable);

    server_uc.client_close();
    assert!(!fb.is_server_open());
    assert_eq!(fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SHARED_CONNECT_TYPE, None).err(), Some(KernReturn::IoNotOpen));
    fb.new_user_client(&TaskCredentials::KERNEL_SELF, K_IOFB_SERVER_CONNECT_TYPE, None).unwrap().client_close();
}
