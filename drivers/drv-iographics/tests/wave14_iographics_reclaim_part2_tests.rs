#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcSpace, KernReturn};

struct MockReclaimFbBackend {
    vbl_ticks: AtomicU64,
}

impl MockReclaimFbBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            vbl_ticks: AtomicU64::new(0),
        })
    }
}

impl FramebufferBackend for MockReclaimFbBackend {
    fn driver_class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60)]
    }
    fn current_mode(&self) -> (i32, i32) {
        (1, 0)
    }
    fn set_display_mode(&self, _mode_id: i32, _depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        Ok(DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60))
    }
    fn vram_phys_frames(&self) -> Vec<u64> {
        vec![0xE000_0000, 0xE000_1000]
    }
    fn vram_size_bytes(&self) -> u64 {
        16 * 1024 * 1024
    }
    fn on_vblank_tick(&self) {
        self.vbl_ticks.fetch_add(1, Ordering::AcqRel);
    }
}

struct TrackingAccelBackend {
    allocated_ids: IrqSpinLock<Vec<u32>>,
    freed_ids: IrqSpinLock<Vec<u32>>,
}

impl TrackingAccelBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allocated_ids: IrqSpinLock::new(Vec::new()),
            freed_ids: IrqSpinLock::new(Vec::new()),
        })
    }
}

impl AcceleratorBackend for TrackingAccelBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "IntelAccelerator",
            model_name: "Intel Iris Plus Graphics".to_string(),
            metal_plugin_name: "AppleIntelICLGraphicsMTLDriver".to_string(),
            metal_plugin_class_name: "MTLIGAccelDevice".to_string(),
            iogl_bundle_name: "AppleIntelICLGraphicsGLDriver".to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: 0x0102_4501,
            vram_total_mb: 1536,
            vendor_id: 0x8086,
            device_id: 0x8A52,
            max_buffer_length: 128 * 1024 * 1024,
            supports_metal: true,
        }
    }

    fn alloc_resource(
        &self,
        resource_id: u32,
        kind: AccelResourceKind,
        size_bytes: u64,
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: u32,
    ) -> Result<AccelResourceDesc, KernReturn> {
        self.allocated_ids.lock().push(resource_id);
        Ok(AccelResourceDesc {
            resource_id,
            kind,
            size_bytes,
            width,
            height,
            bytes_per_row,
            pixel_format,
            iosurface_id: match kind {
                AccelResourceKind::IoSurface(sid) => Some(sid),
                _ => None,
            },
            gpu_va: K_IOACCEL_GPU_VA_BASE + (resource_id as u64) * 0x10_0000,
            phys_frames: Vec::new(),
        })
    }

    fn free_resource(&self, resource_id: u32) -> Result<(), KernReturn> {
        self.freed_ids.lock().push(resource_id);
        Ok(())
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

fn creds_for_pid(pid: u32, uid: u32) -> TaskCredentials {
    TaskCredentials {
        pid,
        uid,
        is_root: uid == 0,
    }
}

#[test]
fn test_ioaccel_shared_user_client_close_frees_unreleased_resources_shmems_and_mtl_events() {
    let backend = TrackingAccelBackend::new();
    let accel_svc = IoAcceleratorService::new(Arc::clone(&backend) as Arc<dyn AcceleratorBackend>);
    let shared_uc = accel_svc
        .new_user_client(&creds_for_pid(700, 501), K_IOACCEL_CONNECT_SHARED, None)
        .unwrap();

    // Allocate 3 GPU resources, 2 shmems, and 2 MTLEvents.
    let (r1, _) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_BUFFER as u64, 65_536],
        &[],
    )
    .unwrap();
    let (r2, _) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_TEXTURE as u64, 0, 256, 256],
        &[],
    )
    .unwrap();
    let (r3, _) = call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_NEW_RESOURCE,
        &[K_IOACCEL_RES_TYPE_BUFFER as u64, 131_072],
        &[],
    )
    .unwrap();
    let (id1, id2, id3) = (r1[0] as u32, r2[0] as u32, r3[0] as u32);

    let (sh1, _) =
        call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_SHMEM, &[16_384], &[]).unwrap();
    let (sh2, _) =
        call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_SHMEM, &[32_768], &[]).unwrap();
    let shmem1_id = sh1[0] as u32;
    let shmem2_id = sh2[0] as u32;

    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_MTLEVENT, &[], &[]).unwrap();
    call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_CREATE_MTLEVENT, &[], &[]).unwrap();

    // Explicitly delete resource 1; leave resources 2 & 3, both shmems, and both MTLEvents leaked on exit.
    call_uc(
        shared_uc.as_ref(),
        K_IOACCEL_SHARED_DELETE_RESOURCE,
        &[id1 as u64],
        &[],
    )
    .unwrap();
    assert_eq!(*backend.freed_ids.lock(), vec![id1]);

    let (st_before, _) = call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_GET_STATE, &[], &[]).unwrap();
    assert_eq!(st_before, vec![2, 2, 2]);
    assert!(shared_uc.client_memory_for_type(shmem1_id, 0).is_ok());

    // Process exits -> `IoAccelSharedUserClient::client_close` frees remaining resources and clears maps.
    shared_uc.client_close();
    // Second close must be idempotent (zero duplicate `backend.free_resource` calls).
    shared_uc.client_close();

    assert_eq!(*backend.allocated_ids.lock(), vec![id1, id2, id3]);
    assert_eq!(*backend.freed_ids.lock(), vec![id1, id2, id3]);

    let (st_after, _) = call_uc(shared_uc.as_ref(), K_IOACCEL_SHARED_GET_STATE, &[], &[]).unwrap();
    assert_eq!(st_after, vec![0, 0, 0]);
    assert_eq!(
        shared_uc.client_memory_for_type(shmem1_id, 0).unwrap_err(),
        KernReturn::IoNotFound
    );
    assert_eq!(
        shared_uc.client_memory_for_type(shmem2_id, 0).unwrap_err(),
        KernReturn::IoNotFound
    );
    assert_eq!(
        shared_uc.client_memory_for_type(id2, 0).unwrap_err(),
        KernReturn::IoNotFound
    );
}

#[test]
fn test_ioframebuffer_prunes_dead_notify_ports_across_9_stages_and_decrements_open_clients() {
    let io_reg = IoRegistry::new();
    let backend = MockReclaimFbBackend::new();
    let fb = IoFramebufferService::new(backend as Arc<dyn FramebufferBackend>, 0, &io_reg);
    assert_eq!(fb.open_clients(), 0);
    assert_eq!(fb.notify_port_count(), 0);

    // WindowServer opens primary `connect_type = 0` and registers a persistent active VBL port.
    let mut ws_space = IpcSpace::new(88);
    let ws_pname = ws_space.allocate_receive_port();
    let ws_port = ws_space.lookup_receive_or_send(ws_pname).unwrap();

    let ws_uc = fb
        .new_user_client(&creds_for_pid(88, 88), K_IOFB_SERVER_CONNECT_TYPE, None)
        .unwrap();
    assert_eq!(fb.open_clients(), 1);
    ws_uc
        .register_notification_port_arc(1, Arc::clone(&ws_port), 0xAA00_0088)
        .unwrap();
    assert_eq!(fb.notify_port_count(), 1);

    // Simulate 9 transient GUI app stages registering notification ports and exiting.
    for stage in 0..9u32 {
        let connect_type = if stage % 2 == 0 {
            K_IOFB_SHARED_CONNECT_TYPE
        } else {
            K_IOFB_SHARED_CONNECT_TYPE_V3
        };
        let app_pid = 1000 + stage;
        let app_uc = fb
            .new_user_client(&creds_for_pid(app_pid, 501), connect_type, None)
            .unwrap();
        assert_eq!(fb.open_clients(), 2);

        let app_port = {
            let mut app_space = IpcSpace::new(app_pid);
            let pname = app_space.allocate_receive_port();
            let port = app_space.lookup_receive_or_send(pname).unwrap();
            app_uc
                .register_notification_port_arc(1, Arc::clone(&port), 0xBB00_0000 | (stage as u64))
                .unwrap();
            assert_eq!(fb.notify_port_count(), 2);
            // `app_space` drops here on GUI app exit, tearing down receive right -> `!port.is_active()`.
            port
        };
        assert!(!app_port.is_active());

        if stage % 2 == 0 {
            // Even before `client_close()`, VBlank tick purges the exited app's dead Mach port!
            fb.notify_vblank_at((stage as u64 + 1) * 16_666_667);
            assert_eq!(fb.notify_port_count(), 1);
            let _ = ws_port.dequeue_message();
            app_uc.client_close();
            // Idempotent repeat `client_close()` must not double-decrement `open_clients`.
            app_uc.client_close();
            assert_eq!(fb.open_clients(), 1);
        } else {
            // Also verify `register_notification_port_arc` / `client_close` prunes dead ports without VBlank.
            app_uc.client_close();
            assert_eq!(fb.open_clients(), 1);
            assert_eq!(fb.notify_port_count(), 1);
        }
    }

    // Final VBlank tick delivers strictly to WindowServer's live port with 0 dead ports accumulated.
    fb.notify_vblank_at(200_000_000);
    assert_eq!(fb.notify_port_count(), 1);
    let vbl_msg = ws_port
        .dequeue_message()
        .expect("WindowServer VBlank notification missing");
    assert_eq!(vbl_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);

    ws_uc.client_close();
    ws_uc.client_close();
    assert_eq!(fb.open_clients(), 0);
    assert_eq!(fb.notify_port_count(), 0);
}

#[test]
fn test_mig_2865_iosurface_mach_port_kobject_no_senders_reclaims_surface_end_to_end() {
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mach::vm::MachTaskContext;
    use rxnu_mach::PortName;
    use rxnu_mig_iokit::client_wire::*;
    use rxnu_mig_iokit::*;

    let io_reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&io_reg), Arc::new(KernelExecutor::new()));
    let (surf_reg, ios_root_entry, _) = register_shared_iosurface_roots(&io_reg);

    let weak_backing = {
        let app_task = MachTaskContext::new(909, 501, false);
        let reply_port = app_task.ipc.lock().allocate_receive_port();
        let svc_port = app_task
            .ipc
            .lock()
            .insert_send_right(ios_root_entry.into_service_port())
            .unwrap();
        let conn_port = parse_single_port_complex_reply(
            &mig.handle_request_packet(
                &app_task,
                &build_req_2862_service_open(svc_port, PortName::NULL, reply_port, 0),
            ),
            MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
        )
        .unwrap();

        let (_, create_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
            &app_task,
            &build_req_2865_connect_method(
                conn_port,
                reply_port,
                K_IOSURFACE_SEL_CREATE,
                &[1024, 768, 4, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
                &[],
                0,
                0,
                0x200,
                4,
                0,
                0,
            ),
        ))
        .unwrap();
        let sid = create_sc[0] as u32;
        let weak = Arc::downgrade(&surf_reg.get_surface(sid).unwrap());

        // Mint real Mach send right (`IoSurfaceMachPortKObject`) via MIG 2865 `sel=35`.
        let (_, port_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
            &app_task,
            &build_req_2865_connect_method(
                conn_port,
                reply_port,
                K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT,
                &[sid as u64],
                &[],
                0,
                0,
                0,
                1,
                0,
                0,
            ),
        ))
        .unwrap();
        assert_ne!(port_sc[0], 0);
        assert_eq!(surf_reg.active_surface_count(), 1);
        assert_eq!(surf_reg.port_token_count(), 1);
        // `app_task` drops here -> `IpcSpace::drop` closes both `conn_port` (`client_close`)
        // and the exported `IOSurfaceSendRight` Mach port (`on_no_senders` -> `release_mach_port_token`).
        weak
    };

    assert_eq!(surf_reg.port_token_count(), 0);
    assert_eq!(surf_reg.active_surface_count(), 0);
    assert!(
        weak_backing.upgrade().is_none(),
        "End-to-end MIG task exit must free both UserClient ref and Mach-port token backing frames"
    );
}
