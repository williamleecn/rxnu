#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use rio_kit::{
    dispatch_sync_checked, publish_apple_disk_images_controller, register_diskimages2_hooks,
    clear_diskimages2_hooks, DiskImages2AttachResult, DiskImages2ConnectRequest, DiskImages2Hooks,
    DiskImages2Session, IoRegistry, MethodArgs, RegistryEntry, RegistryIterator, TaskCredentials,
    UserClientKObject, DI2_CONTROLLER_CLASS_NAME, DI2_CREATE_DEVICE_IN_SIZE,
    DI2_CREATE_DEVICE_OUT_SIZE, DI2_DRIVER_CONNECT_IN_SIZE, DI2_FETCH_REQ_STATS_OUT_SIZE,
    DI2_OP_READ,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_osserialize::{OsValue, PropMap};

static CAPTURED_SESSION: IrqSpinLock<Option<Arc<DiskImages2Session>>> = IrqSpinLock::new(None);
static PROBE_CALLED: AtomicBool = AtomicBool::new(false);

fn test_on_connect(req: DiskImages2ConnectRequest) -> Result<DiskImages2AttachResult, KernReturn> {
    *CAPTURED_SESSION.lock() = Some(Arc::clone(&req.session));
    let mut mp = PropMap::new();
    mp.insert("BSD Name", OsValue::string("disk5"));
    let iomedia = RegistryEntry::new("Apple Disk Image Media", "IOMedia", mp);
    RegistryEntry::attach_child(&req.device_entry, Arc::clone(&iomedia));
    Ok(DiskImages2AttachResult {
        bsd_unit: 5,
        whole_iomedia: iomedia,
    })
}

fn test_on_probe(
    _reg: &Arc<IoRegistry>,
    _dev: &Arc<RegistryEntry>,
    _unit: u32,
    _sess: &Arc<DiskImages2Session>,
) -> Result<(), KernReturn> {
    PROBE_CALLED.store(true, Ordering::Release);
    Ok(())
}

fn test_on_close(_reg: &Arc<IoRegistry>, _dev: &Arc<RegistryEntry>, _unit: u32) {}

#[test]
fn test_diskimages2_controller_and_io_roundtrip_and_live_matching_notification() {
    let reg = IoRegistry::new();
    let ctrl = publish_apple_disk_images_controller(&reg);
    assert_eq!(ctrl.class_name(), DI2_CONTROLLER_CLASS_NAME);

    // 1. Register a live IOMedia matching notification and arm it by draining initial matches.
    let mut match_dict = PropMap::new();
    match_dict.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let wake_port = IpcPort::new_message_queue();
    let iter = RegistryIterator::new_notification(Vec::new());
    let iter_port = Arc::clone(&iter).into_iterator_port();
    assert!(iter.next().is_none(), "draining initial iterator arms it");
    reg.register_matching_notification(
        "IOServiceMatched",
        match_dict.into_os_value(),
        Arc::clone(&wake_port),
        iter_port,
        PortName(0x1234),
        [0xAA, 0xBB, 0xCC, 0, 0, 0, 0, 0],
        Arc::clone(&iter),
    );

    // 2. Open AppleDiskImagesController and call selector 0 (`createDevice`).
    let creds = TaskCredentials {
        pid: 100,
        uid: 0,
        is_root: true,
    };
    let ctrl_port = ctrl.open_user_client(&creds, 0, None).unwrap();
    let KernelObject::IoUserClient(ref k_uc) = *ctrl_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let ctrl_uc = Arc::clone(k_uc.as_any().downcast_ref::<UserClientKObject>().unwrap().client());

    let mut create_in = vec![0u8; DI2_CREATE_DEVICE_IN_SIZE];
    create_in[0..4].copy_from_slice(&9u32.to_le_bytes()); // ABI v9
    create_in[7] = 3; // solid_state | high_throughput
    create_in[8..16].copy_from_slice(&256u64.to_le_bytes()); // 256 blocks
    create_in[16..20].copy_from_slice(&512u32.to_le_bytes()); // 512 bytes/block
    create_in[0x28..0x38].copy_from_slice(&[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ]);
    let img_url = b"file:///Users/rxnu/Downloads/TestHFS.dmg";
    create_in[0x40..0x40 + img_url.len()].copy_from_slice(img_url);
    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    {
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &create_in,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(ctrl_uc.as_ref(), 0, &mut args).unwrap();
    }
    assert_eq!(st_out.len(), DI2_CREATE_DEVICE_OUT_SIZE);
    assert_eq!(st_out[8], 1, "selector 0 must set isNewDevice=1");
    let dev_entry_id = u64::from_le_bytes(st_out[0..8].try_into().unwrap());
    assert!(dev_entry_id > 0);

    // Lookup AppleDiskImageDevice by IORegistryEntryIDMatching.
    let mut id_match = PropMap::new();
    id_match.insert("IORegistryEntryID", OsValue::u64(dev_entry_id));
    let dev_entry = reg
        .find_matching_services(&id_match.into_os_value())
        .next()
        .expect("AppleDiskImageDevice must be findable by entry ID");
    assert!(dev_entry.conforms_to("AppleDiskImageDevice"));
    assert!(dev_entry.conforms_to("IOBlockStorageDevice"));
    assert_eq!(
        dev_entry.get_property("DiskImageURL").as_ref().and_then(|v| v.as_str()),
        Some("file:///Users/rxnu/Downloads/TestHFS.dmg")
    );
    assert_eq!(
        dev_entry.get_property("InstanceID").as_ref().and_then(|v| v.as_str()),
        Some("11223344-5566-7788-99AA-BBCCDDEEFF01")
    );

    // 3. Open DIDeviceIOUserClient, bind fake diskimagesiod task VM, negotiate depth, register port, connect!
    register_diskimages2_hooks(DiskImages2Hooks {
        on_connect: test_on_connect,
        on_probe: test_on_probe,
        on_close: test_on_close,
    });

    let iod_task = MachTaskContext::new(200, 0, false);
    let rw = VmProt::RW;
    let cmd_q_va = iod_task
        .vm
        .lock()
        .map_anonymous_or_file(0, 0x2000, &[], rw)
        .unwrap();
    let shbuf_va = iod_task
        .vm
        .lock()
        .map_anonymous_or_file(0, 0x10000, &[], rw)
        .unwrap();

    let dev_uc_port = dev_entry.open_user_client(&creds, 0, None).unwrap();
    let KernelObject::IoUserClient(ref dk_uc) = *dev_uc_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let dev_uc = Arc::clone(dk_uc.as_any().downcast_ref::<UserClientKObject>().unwrap().client());
    dev_uc.bind_owner_task(Arc::clone(&iod_task));

    // Selector 2: allocate queue depth = 1.
    sc_out.clear();
    st_out.clear();
    {
        let mut args = MethodArgs {
            scalars_in: &[1],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(dev_uc.as_ref(), 2, &mut args).unwrap();
    }
    assert_eq!(sc_out, vec![1]);

    let slot0_port = IpcPort::new_message_queue();
    dev_uc
        .register_notification_port_arc(0, Arc::clone(&slot0_port), 0)
        .unwrap();

    // Selector 0: driverConnect.
    sc_out.clear();
    st_out.clear();
    let mut conn_in = vec![0u8; DI2_DRIVER_CONNECT_IN_SIZE];
    conn_in[0..4].copy_from_slice(&9u32.to_le_bytes());
    conn_in[0x20..0x28].copy_from_slice(&cmd_q_va.to_le_bytes());
    conn_in[0x28..0x30].copy_from_slice(&shbuf_va.to_le_bytes());
    conn_in[0x30..0x34].copy_from_slice(&4096u32.to_le_bytes()); // max_io_size
    conn_in[0x34..0x38].copy_from_slice(&4096u32.to_le_bytes()); // shared_buffer_size
    conn_in[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // extra_buffers
    conn_in[0x3c..0x3e].copy_from_slice(&4u16.to_le_bytes()); // num_shared_buffers
    conn_in[0x3e] = 1; // read_only
    {
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &conn_in,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(dev_uc.as_ref(), 0, &mut args).unwrap();
    }

    // Verify DIDeviceIOUserClient child carries IOUserClientCreator for DIAttachedDeviceInfo::setDI2PIDWithDevice.
    let uc_child = dev_entry
        .children()
        .into_iter()
        .find(|c| c.conforms_to("DIDeviceIOUserClient"))
        .expect("DIDeviceIOUserClient child must exist under AppleDiskImageDevice");
    assert_eq!(
        uc_child
            .get_property("IOUserClientCreator")
            .as_ref()
            .and_then(|v| v.as_str()),
        Some("pid 200, diskimagesiod")
    );

    // Verify IOServiceWaitQuiet triggers partition probing even when called by owner_pid (diskimagesiod).
    PROBE_CALLED.store(false, Ordering::Release);
    dev_entry.wait_quiet(200).unwrap();
    assert!(PROBE_CALLED.load(Ordering::Acquire));

    // Selector 4: fetchRequestsStat returns 0x784 zero bytes.
    st_out.clear();
    {
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(dev_uc.as_ref(), 4, &mut args).unwrap();
    }
    assert_eq!(st_out.len(), DI2_FETCH_REQ_STATS_OUT_SIZE);

    // 4. Simulate diskimagesiod worker servicing an unaligned-chunk READ with aligned-down return!
    let sess = CAPTURED_SESSION.lock().clone().expect("session captured");
    let dev_uc_worker = Arc::clone(&dev_uc);
    let task_worker = Arc::clone(&iod_task);
    let port_worker = Arc::clone(&slot0_port);
    let worker = thread::spawn(move || {
        // Wait for Mach wakeup message on slot0_port.
        while port_worker.pending_messages() == 0 {
            thread::yield_now();
        }
        let msg = port_worker.dequeue_message().unwrap();
        assert_ne!(msg.msgh_id, 1);

        let hdr = task_worker.vm.lock().read_user_bytes(cmd_q_va, 0x28).unwrap();
        let start = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let size = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        assert_eq!(start, 512);
        assert_eq!(size, 512);
        assert_eq!(hdr[16], DI2_OP_READ);
        let b0_ptr = u64::from_le_bytes(hdr[0x18..0x20].try_into().unwrap());

        // Simulate UDIF chunk expansion: align start down to 0, return 4096 bytes with "H+DMG_OK" at offset 512!
        let mut page = vec![0u8; 4096];
        page[512..520].copy_from_slice(b"H+DMG_OK");
        task_worker.vm.lock().write_user_bytes(b0_ptr, &page).unwrap();
        let mut updated_hdr = hdr;
        updated_hdr[0..8].copy_from_slice(&0u64.to_le_bytes());
        updated_hdr[8..16].copy_from_slice(&4096u64.to_le_bytes());
        updated_hdr[0x20..0x24].copy_from_slice(&4096u32.to_le_bytes());
        task_worker.vm.lock().write_user_bytes(cmd_q_va, &updated_hdr).unwrap();

        let mut w_sc = Vec::new();
        let mut w_st = Vec::new();
        let mut args = MethodArgs {
            scalars_in: &[0, 0],
            struct_in: &[],
            scalars_out: &mut w_sc,
            struct_out: &mut w_st,
        };
        dispatch_sync_checked(dev_uc_worker.as_ref(), 1, &mut args).unwrap();
    });

    let mut read_buf = [0u8; 512];
    sess.read_bytes(512, &mut read_buf).unwrap();
    worker.join().unwrap();
    assert_eq!(&read_buf[0..8], b"H+DMG_OK");

    // 5. Verify live IOMedia matching notification wakes subscriber and enqueues the new IOMedia!
    let child_media = dev_entry
        .children()
        .into_iter()
        .find(|c| c.conforms_to("IOMedia"))
        .unwrap();
    reg.notify_service_matched(&child_media);
    assert_eq!(wake_port.pending_messages(), 1);
    let ping = wake_port.dequeue_message().unwrap();
    assert_eq!(ping.msgh_id, 53);
    assert_eq!(ping.local_port, PortName(0x1234));
    assert_eq!(ping.payload.len(), 72);
    assert_eq!(u32::from_le_bytes(ping.payload[4..8].try_into().unwrap()), 101);
    let matched_entry = iter.next().expect("live IOMedia must be queued in iterator");
    assert_eq!(matched_entry.entry_id(), child_media.entry_id());

    clear_diskimages2_hooks();
}
