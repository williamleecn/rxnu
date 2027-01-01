#![forbid(unsafe_code)]

//! Wave 9 Track 8 integration tests for `IrqRwLock` upgrades and lock-free `AtomicBool`
//! fast-paths across `drv-iographics`.

use std::sync::{Arc, Barrier};
use std::thread;

use drv_iographics::accelerator::{
    AccelDeviceCaps, AcceleratorBackend, IoAcceleratorService,
};
use drv_iographics::consts::{
    K_IOACCEL_CMDQ_SET_NOTIFICATION_PORT, K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS,
    K_IOACCEL_CONNECT_COMMAND_QUEUE,
};
use drv_iographics::display::{IoDisplayConnectService, IoDisplayWranglerService};
use drv_iographics::hid_system::publish_hid_system;
use drv_iographics::iosurface_shared_backing::{
    IoSurfaceCreateSpec, IoSurfaceSharedRegistry, IoSurfaceSharedRootService,
    K_IOSURFACE_LOCK_READ_ONLY, K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT,
    K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT, K_IOSURFACE_PIXEL_FORMAT_BGRA,
    K_IOSURFACE_ROW_ALIGN_BYTES, K_IOSURFACE_SEL_COPY_VALUE, K_IOSURFACE_SEL_LOCK,
    K_IOSURFACE_SEL_LOOKUP, K_IOSURFACE_SEL_REMOVE_SURFACE_NOTIFY,
    K_IOSURFACE_SEL_SET_SURFACE_NOTIFY, K_IOSURFACE_SEL_SET_VALUE, K_IOSURFACE_SEL_UNLOCK,
};
use rio_kit::{IoRegistry, MethodArgs, ServiceInstance, TaskCredentials};
use rxnu_mach::IpcPort;
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

struct MockAccelBackend;

impl AcceleratorBackend for MockAccelBackend {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "AGXAcceleratorG15G",
            model_name: "RXNU Mock GPU".to_string(),
            metal_plugin_name: "AGXMetalG15G".to_string(),
            metal_plugin_class_name: "AGXG15GDevice".to_string(),
            iogl_bundle_name: "AppleMetalOpenGLRenderer".to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: 0x0102_0001,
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
    let alloc_size = (bytes_per_row as usize) * (height as usize);
    IoSurfaceCreateSpec {
        width,
        height,
        bytes_per_element: 4,
        element_width: 1,
        element_height: 1,
        bytes_per_row,
        alloc_size,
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
fn unset_port_and_registry_fast_paths() {
    let backend: Arc<dyn AcceleratorBackend> = Arc::new(MockAccelBackend);
    let accel = IoAcceleratorService::new(backend);
    assert!(!accel.has_iosurface_registry());
    assert!(accel.service_entry().is_none());
    assert!(accel.linked_client_pairs().is_empty());

    let cmdq = accel
        .new_user_client(&root_creds(88), K_IOACCEL_CONNECT_COMMAND_QUEUE, None)
        .expect("open cmdq");
    // Unset notify port fast-path: set-refcon and submit succeed without locking notify_port.
    let (mut so, mut bo) = (Vec::new(), Vec::new());
    let mut args = MethodArgs {
        scalars_in: &[0x1234],
        struct_in: &[],
        scalars_out: &mut so,
        struct_out: &mut bo,
    };
    cmdq.call_sync(K_IOACCEL_CMDQ_SET_NOTIFICATION_PORT, &mut args)
        .expect("set notify refcon on unset port");

    let (mut sub_so, mut sub_bo) = (Vec::new(), Vec::new());
    let mut sub_args = MethodArgs {
        scalars_in: &[1, 0, 16],
        struct_in: &[],
        scalars_out: &mut sub_so,
        struct_out: &mut sub_bo,
    };
    cmdq.call_sync(K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS, &mut sub_args)
        .expect("submit without notify port");
    assert_eq!(sub_so.len(), 1);

    // Register notify port, then verify submission still succeeds and close clears it.
    let port = IpcPort::new_message_queue();
    cmdq.register_notification_port_arc(0, Arc::clone(&port), 0xCAFE)
        .expect("register notify port");
    let (mut sub2_so, mut sub2_bo) = (Vec::new(), Vec::new());
    let mut sub2 = MethodArgs {
        scalars_in: &[1, 0, 16],
        struct_in: &[],
        scalars_out: &mut sub2_so,
        struct_out: &mut sub2_bo,
    };
    cmdq.call_sync(K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS, &mut sub2)
        .expect("submit with notify port");
    assert_eq!(sub2_so.len(), 1);
    cmdq.client_close();

    // Bind IOSurface registry and verify atomic presence flag flips.
    let sreg = Arc::new(IoSurfaceSharedRegistry::new());
    accel.bind_iosurface_registry(Arc::clone(&sreg));
    assert!(accel.has_iosurface_registry());

    // Wrangler unset notify ports fast-path.
    let wrangler = IoDisplayWranglerService::new();
    assert!(!wrangler.has_notify_ports());
    let wuc = wrangler
        .new_user_client(&root_creds(88), 0, None)
        .expect("open wrangler uc");
    wuc.register_notification_port_arc(0, port, 0xBEEF)
        .expect("register wrangler notify");
    assert!(wrangler.has_notify_ports());
}

#[test]
fn concurrent_8_thread_iosurface_rwlock_stress() {
    let reg = Arc::new(IoSurfaceSharedRegistry::new());
    let svc = Arc::new(IoSurfaceSharedRootService::new(Arc::clone(&reg)));
    let surf = reg.create_surface(88, bgra_spec(64, 64)).expect("create");
    let sid = surf.surface_id;
    surf.write_pixels(0, &[0xAB; 64]);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8u32 {
        let reg = Arc::clone(&reg);
        let svc = Arc::clone(&svc);
        let surf = Arc::clone(&surf);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 100 + tid;
            let uc = svc
                .new_user_client(&root_creds(pid), 0, None)
                .expect("new_user_client");

            barrier.wait();

            for i in 0..40u32 {
                // Lookup via registry (shared read + ref update)
                let (mut lu_so, mut lu_bo) = (Vec::new(), Vec::new());
                let mut lu = MethodArgs {
                    scalars_in: &[sid as u64],
                    struct_in: &[],
                    scalars_out: &mut lu_so,
                    struct_out: &mut lu_bo,
                };
                uc.call_sync(K_IOSURFACE_SEL_LOOKUP, &mut lu)
                    .expect("lookup");
                assert_eq!(lu_so[0], sid as u64);

                // Read-only lock/unlock + seed/use_count lock-free reads
                let (mut lock_so, mut lock_bo) = (Vec::new(), Vec::new());
                let mut lock_a = MethodArgs {
                    scalars_in: &[sid as u64, K_IOSURFACE_LOCK_READ_ONLY as u64],
                    struct_in: &[],
                    scalars_out: &mut lock_so,
                    struct_out: &mut lock_bo,
                };
                uc.call_sync(K_IOSURFACE_SEL_LOCK, &mut lock_a)
                    .expect("lock ro");
                let (mut unlock_so, mut unlock_bo) = (Vec::new(), Vec::new());
                let mut unlock_a = MethodArgs {
                    scalars_in: &[sid as u64, K_IOSURFACE_LOCK_READ_ONLY as u64],
                    struct_in: &[],
                    scalars_out: &mut unlock_so,
                    struct_out: &mut unlock_bo,
                };
                uc.call_sync(K_IOSURFACE_SEL_UNLOCK, &mut unlock_a)
                    .expect("unlock ro");

                // Shared read memory mapping for pixel, state, and timestamp pages
                assert!(uc.client_memory_for_type(sid, 0).is_ok());
                assert!(uc
                    .client_memory_for_type(sid | K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT, 0)
                    .is_ok());
                assert!(uc
                    .client_memory_for_type(sid | K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT, 0)
                    .is_ok());

                // Snapshot & pixel read use shared IrqRwLock::read()
                let snap = surf.snapshot();
                assert_eq!(snap.surface_id, sid);
                let px = surf.read_pixels(0, 16).expect("read_pixels");
                assert_eq!(px.len(), 16);

                // CopyValue (read) and periodic SetValue (write)
                let (mut cv_so, mut cv_bo) = (Vec::new(), Vec::new());
                let mut cv = MethodArgs {
                    scalars_in: &[sid as u64],
                    struct_in: &[],
                    scalars_out: &mut cv_so,
                    struct_out: &mut cv_bo,
                };
                uc.call_sync(K_IOSURFACE_SEL_COPY_VALUE, &mut cv)
                    .expect("copy_value");
                assert!(cv_bo.len() >= 12);

                if i % 8 == 0 && tid < 2 {
                    let dict = OsValue::Dict(vec![(
                        format!("k_{tid}"),
                        OsValue::u32(i),
                    )]);
                    let encoded = encode_binary(&dict).expect("encode");
                    let mut payload = Vec::with_capacity(12 + encoded.len());
                    payload.extend_from_slice(&sid.to_le_bytes());
                    payload.extend_from_slice(&0u64.to_le_bytes());
                    payload.extend_from_slice(&encoded);
                    let (mut sv_so, mut sv_bo) = (Vec::new(), Vec::new());
                    let mut sv = MethodArgs {
                        scalars_in: &[],
                        struct_in: &payload,
                        scalars_out: &mut sv_so,
                        struct_out: &mut sv_bo,
                    };
                    uc.call_sync(K_IOSURFACE_SEL_SET_VALUE, &mut sv)
                        .expect("set_value");
                }

                // Unset notify port fast-path on IOSurfaceUserClient
                if i % 10 == 0 {
                    let (mut n_so, mut n_bo) = (Vec::new(), Vec::new());
                    let mut n_args = MethodArgs {
                        scalars_in: &[sid as u64],
                        struct_in: &[],
                        scalars_out: &mut n_so,
                        struct_out: &mut n_bo,
                    };
                    uc.call_sync(K_IOSURFACE_SEL_SET_SURFACE_NOTIFY, &mut n_args)
                        .expect("set surface notify unset");
                    uc.call_sync(K_IOSURFACE_SEL_REMOVE_SURFACE_NOTIFY, &mut n_args)
                        .expect("remove surface notify");
                }
            }

            uc.client_close();
            assert!(reg.get_surface(sid).is_some());
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }

    assert!(reg.release_surface_for_task(88, sid).expect("final release"));
    assert_eq!(reg.active_surface_count(), 0);
}

#[test]
fn concurrent_8_thread_accel_wrangler_display_hid_property_stress() {
    let io_reg = IoRegistry::new();
    let backend: Arc<dyn AcceleratorBackend> = Arc::new(MockAccelBackend);
    let accel = IoAcceleratorService::new(backend);
    let wrangler = IoDisplayWranglerService::new();
    let display_conn = IoDisplayConnectService::default_display0();
    let (hid, _hid_entry) = publish_hid_system(&io_reg);

    wrangler.attach_framebuffer(1);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8u32 {
        let accel = Arc::clone(&accel);
        let wrangler = Arc::clone(&wrangler);
        let display_conn = Arc::clone(&display_conn);
        let hid = Arc::clone(&hid);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let creds = root_creds(200 + tid);
            barrier.wait();
            for i in 0..64u32 {
                let mut props = PropMap::new();
                accel.export_properties(&mut props);
                assert!(props.get("IOAccelRevision").is_some());
                let _ = accel.service_entry();
                let _ = accel.linked_client_pairs();

                let mut wprops = PropMap::new();
                wrangler.export_properties(&mut wprops);
                assert!(wprops.get("IOPowerManagement").is_some());
                assert!(!wrangler.attached_framebuffers().is_empty());

                let mut dprops = PropMap::new();
                display_conn.export_properties(&mut dprops);
                assert!(dprops.get("IOName").is_some());

                assert!(hid.service_entry().is_some());

                if i % 16 == 0 {
                    let update = OsValue::Dict(vec![(
                        format!("writer_{tid}"),
                        OsValue::u32(i),
                    )]);
                    wrangler
                        .set_properties(&creds, &update)
                        .expect("wrangler set_properties");
                    display_conn
                        .set_properties(&creds, &update)
                        .expect("display_conn set_properties");
                    wrangler.attach_framebuffer(1 + (tid as u64));
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }
    assert!(wrangler.attached_framebuffers().len() >= 2);
}
