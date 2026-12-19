#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use drv_iographics::*;
use rio_kit::*;
use rxnu_mach::KernReturn;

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

struct MockFullGop1280x800Backend;

impl FramebufferBackend for MockFullGop1280x800Backend {
    fn driver_class_name(&self) -> &'static str {
        "AppleGOPFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![DisplayModeDesc::simple_32bpp(1, 1280, 800, 60)]
    }
    fn current_mode(&self) -> (i32, i32) {
        (1, 0)
    }
    fn set_display_mode(&self, _mode_id: i32, _depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        Ok(DisplayModeDesc::simple_32bpp(1, 1280, 800, 60))
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        // 1280 * 800 * 4 = 4,096,000 bytes = 1,000 contiguous 4 KiB pages @ 0xc000_0000
        (0..1000u64).map(|i| 0xC000_0000 + i * 4096).collect()
    }
    fn vram_size_bytes(&self) -> u64 {
        1280 * 800 * 4
    }
}

#[test]
fn test_wave4_iopm_root_domain_mig_and_uid_88_gop_vram_0xc0000000_and_connect_type_3() {
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mach::vm::MachTaskContext;
    use rxnu_mach::PortName;
    use rxnu_mig_iokit::client_wire::*;
    use rxnu_mig_iokit::*;

    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let wrangler = IoDisplayWranglerService::new();
    let wrangler_entry = registry.root().publish_named_child(
        "IODisplayWrangler",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&wrangler) as Arc<dyn ServiceInstance>,
    );
    let (_hid_svc, hid_entry) = publish_hid_system(&registry);
    let (_shared_ios, ios_root_entry, _ios_core) = register_shared_iosurface_roots(&registry);
    let gop_tree = publish_framebuffer_tree(
        &registry,
        registry.root(),
        Arc::new(MockFullGop1280x800Backend),
        0,
        Some(&wrangler),
    );

    // 1) `WindowServer -daemon` running as non-root `_windowserver` (`uid = 88, is_root = false`)!
    let ws_task = MachTaskContext::new(110, 88, false);
    assert_eq!(ws_task.effective_uid(), 88);
    let reply_port = ws_task.ipc.lock().allocate_receive_port();

    // `IORegisterForSystemPower`: match `IOPMrootDomain`, open via MIG 2862, call selectors 3/4/11, map shmem
    let pm_svc_port = ws_task
        .ipc
        .lock()
        .insert_send_right(registry.pm_root_domain_entry().into_service_port())
        .unwrap();
    let pm_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(pm_svc_port, PortName::NULL, reply_port, 0),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open IOPMrootDomain");

    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            pm_conn,
            reply_port,
            K_PM_ALLOW_POWER_CHANGE,
            &[0x1234],
            &[],
            0,
            0,
            0,
            0,
            0,
            0,
        ),
    ))
    .unwrap();
    let (_, sleep_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            pm_conn,
            reply_port,
            K_PM_GET_SYSTEM_SLEEP_TYPE,
            &[],
            &[],
            0,
            0,
            0,
            2,
            0,
            0,
        ),
    ))
    .unwrap();
    assert_eq!(sleep_sc, vec![1]);
    let (pm_va, pm_sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(pm_conn, PortName::NULL, reply_port, 0, 0),
    ))
    .unwrap();
    assert!(pm_va != 0 && pm_sz == 4096);

    // 2) UID 88 opens `IODisplayWrangler` (MIG 2862)
    let wr_port = ws_task
        .ipc
        .lock()
        .insert_send_right(wrangler_entry.into_service_port())
        .unwrap();
    let wr_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(wr_port, PortName::NULL, reply_port, 0),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open IODisplayWrangler");
    assert_ne!(wr_conn, PortName::NULL);

    // 3) UID 88 opens `AppleGOPFramebuffer@0` with BOTH `connect_type = 0` AND `connect_type = 3`!
    let fb_svc_port = ws_task
        .ipc
        .lock()
        .insert_send_right(gop_tree.fb_entry.into_service_port())
        .unwrap();
    let fb_shared_v3 = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(
                fb_svc_port,
                PortName::NULL,
                reply_port,
                K_IOFB_SHARED_CONNECT_TYPE_V3,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open AppleGOPFramebuffer@0 connect_type = 3");

    let fb_server_v0 = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(
                fb_svc_port,
                PortName::NULL,
                reply_port,
                K_IOFB_SERVER_CONNECT_TYPE,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("UID 88 open AppleGOPFramebuffer@0 connect_type = 0");

    // 0-scalar `extGetVRAMMapOffset` (selector 8) succeeds for Apple CoreDisplay
    let (_, vram_off_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            fb_server_v0,
            reply_port,
            K_IOFB_EXT_GET_VRAM_MAP_OFFSET,
            &[],
            &[],
            0,
            0,
            0,
            1,
            0,
            0,
        ),
    ))
    .expect("0-arg selector 8 extGetVRAMMapOffset");
    assert_eq!(vram_off_sc, vec![0]);

    // `client_memory_for_type(0)` (`kIOFBSystemAperture`) maps physical `0xc0000000` (`4,096,000` bytes) RW!
    let (vram_va, vram_sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(
            fb_server_v0,
            PortName::NULL,
            reply_port,
            K_IOFB_SYSTEM_APERTURE,
            0,
        ),
    ))
    .expect("UID 88 map kIOFBSystemAperture (0)");
    assert!(vram_va != 0 && vram_sz == 4_096_000);
    // Confirm writable in `ws_task.vm`!
    ws_task
        .vm
        .lock()
        .write_user_bytes(vram_va, &[0xFF, 0xAA, 0x55, 0xFF])
        .expect("Ring 3 UID 88 write into mapped GOP VRAM");

    // `connect_type = 3` (`kIOFBSharedConnectType`, `StdFBShmem_t`) maps shared cursor shmem RW cleanly!
    let (sh_va_100, sh_sz_100) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(
            fb_shared_v3,
            PortName::NULL,
            reply_port,
            K_IOFB_CURSOR_MEMORY,
            0,
        ),
    ))
    .expect("UID 88 map StdFBShmem_t via connect_type=3 (100)");
    assert!(sh_va_100 != 0 && sh_sz_100 >= 4096);
    ws_task
        .vm
        .lock()
        .write_user_bytes(sh_va_100, &0i32.to_le_bytes())
        .expect("Ring 3 atomic cursorSema write on connect_type=3 StdFBShmem_t");

    let (sh_va_0, sh_sz_0) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &ws_task,
        &build_req_2863_map_memory(fb_shared_v3, PortName::NULL, reply_port, 0, 0),
    ))
    .expect("UID 88 map StdFBShmem_t via connect_type=3 (0)");
    assert_eq!(sh_sz_0, sh_sz_100);
    assert!(sh_va_0 != 0);

    // 4) UID 88 opens `IOHIDSystem` & `IOSurfaceRoot` + calls `IOSurfaceSetOwnership` (selector 29)
    let hid_port = ws_task
        .ipc
        .lock()
        .insert_send_right(hid_entry.into_service_port())
        .unwrap();
    let hid_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &ws_task,
            &build_req_2862_service_open(
                hid_port,
                PortName::NULL,
                reply_port,
                K_IOHID_SERVER_CONNECT_TYPE,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    assert_ne!(hid_conn, PortName::NULL);

    let ios_creds = TaskCredentials {
        pid: 110,
        uid: 88,
        is_root: false,
    };
    let ios_uc = ios_root_entry
        .service_instance()
        .unwrap()
        .new_user_client(&ios_creds, 0, None)
        .unwrap();
    let (sc, _) = call_uc(ios_uc.as_ref(), K_IOSURFACE_SEL_CREATE, &[64, 64, 4], &[]).unwrap();
    let sid = sc[0];
    call_uc(ios_uc.as_ref(), 29, &[sid, 88], &[]).expect("UID 88 IOSurfaceSetOwnership");
    assert_eq!(call_uc(ios_uc.as_ref(), 19, &[sid], &[]).unwrap().0, vec![0]);
}

#[test]
fn test_coredisplay_x86_64_aperture_0_validate_204b_always_show_0x0f_and_sel21_4scalars() {
    let registry = IoRegistry::new();
    let fb = IoFramebufferService::new(Arc::new(MockFullGop1280x800Backend), 0, &registry);
    let ws_creds = TaskCredentials {
        pid: 110,
        uid: 88,
        is_root: false,
    };
    let uc = fb
        .new_user_client(&ws_creds, K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();

    // 1. Selector 8 (`extGetVRAMMapOffset`): CoreDisplay passes `scalars_in = &[0]` (`kIOFBSystemAperture`)
    //    even though `AppleGOPFramebuffer@0` has `mode_id == 1`!
    let (off_sc, _) = call_uc(uc.as_ref(), K_IOFB_EXT_GET_VRAM_MAP_OFFSET, &[0], &[])
        .expect("selector 8 with aperture=0 must not return IoBadArgument");
    assert_eq!(off_sc, vec![0]);

    // 2. Selector 5 (`getInformationForDisplayMode`): `DisplayModeDesc::simple_32bpp` sets `flags == 0x0f`
    //    (including `K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG = 0x08`).
    let (_, mode_desc_204) =
        call_uc(uc.as_ref(), K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, &[1], &[]).unwrap();
    assert_eq!(mode_desc_204.len(), IO_FB_DISPLAY_MODE_DESC_SIZE);
    let parsed_desc = IoFbDisplayModeDescription::decode(&mode_desc_204).unwrap();
    assert_eq!(parsed_desc.info.flags, 0x0F);
    assert_ne!(parsed_desc.info.flags & K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG, 0);

    // 3. Selector 17 (`0x11`, `validateDetailedTiming`): CoreDisplay `IOFBDriverPreflight` passes 204B (`0xcc`)
    let (_, val_204) = call_uc(
        uc.as_ref(),
        K_IOFB_EXT_VALIDATE_DETAILED_TIMING,
        &[],
        &mode_desc_204,
    )
    .expect("selector 17 must accept 204-byte IoFbDisplayModeDescription");
    assert_eq!(val_204.len(), 204);
    assert_eq!(
        IoFbDisplayModeDescription::decode(&val_204).unwrap(),
        parsed_desc
    );

    // Also test 168-byte `IOTimingInformation` slice (`[36..204]`)
    let (_, val_168) = call_uc(
        uc.as_ref(),
        K_IOFB_EXT_VALIDATE_DETAILED_TIMING,
        &[],
        &mode_desc_204[36..204],
    )
    .expect("selector 17 must accept 168-byte IOTimingInformation");
    assert_eq!(val_168.len(), 168);

    // 4. Selector 21 (`0x15`, `registerForInterruptType`): 4 scalar inputs `[1, 0, machPort, 0x20]`
    call_uc(
        uc.as_ref(),
        K_IOFB_EXT_END_CONNECTION_CHANGE,
        &[1, 0, 0x1303, 0x20],
        &[],
    )
    .expect("selector 21 with 4 scalars from CoreDisplay::Framebuffer must succeed");
}
