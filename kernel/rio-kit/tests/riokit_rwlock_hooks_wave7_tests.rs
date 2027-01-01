#![forbid(unsafe_code)]

//! Wave 7 Track 8: `rio-kit` read-mostly `IrqRwLock` upgrade & lock-free
//! `DiskImages2` / `HDIX` hook fast-path regression tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rio_kit::{
    clear_diskimages2_hooks, clear_hdix_attach_hook, diskimages2_hooks, has_diskimages2_hooks,
    has_hdix_attach_hook, hdix_attach_hook, lookup_devicetree_options_entry,
    publish_io_hdix_controller, register_diskimages2_hooks, register_hdix_attach_hook,
    DiskImages2AttachResult, DiskImages2ConnectRequest, DiskImages2Hooks, DiskImages2Session,
    HdixRamDiskRequest, IoRegistry, MethodArgs, RegistryEntry, RegistryIterator, ServiceInstance,
    TaskCredentials, K_PM_GET_AGGRESSIVENESS, K_PM_GET_SYSTEM_SLEEP_TYPE,
    K_PM_SET_AGGRESSIVENESS,
};
use rxnu_mach::{IpcPort, KernReturn, PortName};
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

static HOOK_SERIAL: Mutex<()> = Mutex::new(());
static DI2_CLOSE_COUNT: AtomicU64 = AtomicU64::new(0);
static HDIX_ATTACH_COUNT: AtomicU64 = AtomicU64::new(0);

fn mock_di2_connect(_req: DiskImages2ConnectRequest) -> Result<DiskImages2AttachResult, KernReturn> {
    Err(KernReturn::IoUnsupported)
}

fn mock_di2_probe(
    _reg: &Arc<IoRegistry>,
    _entry: &Arc<RegistryEntry>,
    _unit: u32,
    _session: &Arc<DiskImages2Session>,
) -> Result<(), KernReturn> {
    Ok(())
}

fn mock_di2_close(_reg: &Arc<IoRegistry>, _entry: &Arc<RegistryEntry>, _unit: u32) {
    DI2_CLOSE_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn mock_hdix_attach(_req: HdixRamDiskRequest) -> Result<u32, KernReturn> {
    Ok(HDIX_ATTACH_COUNT.fetch_add(1, Ordering::AcqRel) as u32 + 10)
}

struct Wave7Service {
    name: &'static str,
}

impl ServiceInstance for Wave7Service {
    fn class_name(&self) -> &'static str {
        self.name
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("Wave7Prop", OsValue::u64(708));
    }
}

fn make_create_drive64_input(sectors: u64) -> Vec<u8> {
    let mut dict = PropMap::new();
    dict.insert("image-path", OsValue::string(&format!("ram://{sectors}")));
    dict.insert("hdik-unique-identifier", OsValue::string("wave7-hdix-id"));
    let payload = encode_binary(&dict.into_os_value()).expect("encode binary plist");

    let mut buf = vec![0u8; 256 + payload.len()];
    buf[0..4].copy_from_slice(&0xBEEF_FEEDu32.to_le_bytes());
    buf[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    buf[256..].copy_from_slice(&payload);
    buf
}

#[test]
fn wave7_lockfree_di2_and_hdix_hooks_concurrent_8_threads() {
    let _guard = HOOK_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    clear_diskimages2_hooks();
    clear_hdix_attach_hook();
    DI2_CLOSE_COUNT.store(0, Ordering::Relaxed);
    HDIX_ATTACH_COUNT.store(0, Ordering::Relaxed);

    // Unregistered fast-path: returns false / None without acquiring any write/spin lock.
    assert!(!has_diskimages2_hooks());
    assert!(diskimages2_hooks().is_none());
    assert!(!has_hdix_attach_hook());
    assert!(hdix_attach_hook().is_none());

    register_diskimages2_hooks(DiskImages2Hooks {
        on_connect: mock_di2_connect,
        on_probe: mock_di2_probe,
        on_close: mock_di2_close,
    });
    register_hdix_attach_hook(mock_hdix_attach);

    assert!(has_diskimages2_hooks());
    assert!(has_hdix_attach_hook());

    let reg = IoRegistry::new();
    let hdix_entry = publish_io_hdix_controller(&reg);
    let hdix_svc = hdix_entry.service_instance().expect("hdix service");

    let threads = 8;
    let iters = 32;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let reg_c = Arc::clone(&reg);
        let entry_c = Arc::clone(&hdix_entry);
        let svc_c = Arc::clone(&hdix_svc);
        let barrier_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let uc = svc_c
                .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
                .expect("hdix uc");
            let input = make_create_drive64_input(2048);
            barrier_c.wait();
            for i in 0..iters {
                let hooks = diskimages2_hooks().expect("di2 hooks registered");
                (hooks.on_close)(&reg_c, &entry_c, i as u32);

                let _hook = hdix_attach_hook().expect("hdix hook registered");

                let mut scalars_out = Vec::new();
                let mut struct_out = Vec::new();
                let mut args = MethodArgs {
                    scalars_in: &[],
                    struct_in: &input,
                    scalars_out: &mut scalars_out,
                    struct_out: &mut struct_out,
                };
                uc.call_sync(0, &mut args).expect("hdix createDrive64");
                assert_eq!(struct_out.len(), 4);
            }
        }));
    }

    for h in handles {
        h.join().expect("hook worker panicked");
    }

    assert_eq!(DI2_CLOSE_COUNT.load(Ordering::Relaxed), (threads * iters) as u64);
    assert_eq!(HDIX_ATTACH_COUNT.load(Ordering::Relaxed), (threads * iters) as u64);

    clear_diskimages2_hooks();
    clear_hdix_attach_hook();
    assert!(!has_diskimages2_hooks());
    assert!(diskimages2_hooks().is_none());
    assert!(!has_hdix_attach_hook());
    assert!(hdix_attach_hook().is_none());
}

#[test]
fn wave7_concurrent_8_thread_rwlock_registry_resources_iopm_kobject() {
    let reg = IoRegistry::new();
    let svc = Arc::new(Wave7Service {
        name: "Wave7TestService",
    });
    let node = RegistryEntry::with_service("Wave7Node", "org.rxnu.test.wave7", svc);
    node.set_property("StaticWave7", OsValue::string("ok"));
    RegistryEntry::attach_child(reg.root(), Arc::clone(&node));

    // Zero-subscription fast-path for notify_service_matched / notify_service_terminated.
    reg.notify_service_matched(&node);
    reg.notify_service_terminated(&node);

    // Pre-seed IOResources and IOPMrootDomain aggressiveness state.
    reg.publish_resource_value("Wave7Resource", OsValue::u64(99));
    assert!(reg.has_resource("Wave7Resource"));
    let pm_svc = Arc::clone(reg.pm_root_domain_service());
    let pm_entry = Arc::clone(reg.pm_root_domain_entry());
    let pm_uc = pm_svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("pm uc");
    let mut set_scalars_out = Vec::new();
    let mut set_out = Vec::new();
    let mut set_args = MethodArgs {
        scalars_in: &[3, 42],
        struct_in: &[],
        scalars_out: &mut set_scalars_out,
        struct_out: &mut set_out,
    };
    pm_uc
        .call_sync(K_PM_SET_AGGRESSIVENESS, &mut set_args)
        .expect("set aggressiveness");

    // Pre-create kobject port and confirm repeated reads return the same active port.
    let expected_port = node.into_service_port();
    assert!(expected_port.is_active());

    // Register a live matching notification so read-path dispatch is also exercised concurrently.
    let wake_port = IpcPort::new_message_queue();
    let iter = RegistryIterator::new_notification(Vec::new());
    let iter_port = Arc::clone(&iter).into_iterator_port();
    let mut match_dict = PropMap::new();
    match_dict.insert("IOProviderClass", OsValue::string("Wave7TestService"));
    reg.register_matching_notification(
        "IOServiceMatched",
        match_dict.into_os_value(),
        Arc::clone(&wake_port),
        iter_port,
        PortName::from_slot_and_gen(77, 1),
        [0u64; 8],
        iter,
    );

    let threads = 8;
    let iters = 64;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let reg_c = Arc::clone(&reg);
        let node_c = Arc::clone(&node);
        let pm_svc_c = Arc::clone(&pm_svc);
        let pm_entry_c = Arc::clone(&pm_entry);
        let pm_uc_c = Arc::clone(&pm_uc);
        let expected_port_c = Arc::clone(&expected_port);
        let barrier_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier_c.wait();
            for _ in 0..iters {
                // IoRegistry matching + live notification read-lock dispatch
                let mut d = PropMap::new();
                d.insert("IOProviderClass", OsValue::string("Wave7TestService"));
                let found = reg_c.find_matching_services(&d.into_os_value());
                assert!(!found.is_empty());
                reg_c.notify_service_matched(&node_c);

                // IOResources read-lock queries
                assert!(reg_c.has_resource("Wave7Resource"));
                assert_eq!(reg_c.resource_property("Wave7Resource"), Some(OsValue::u64(99)));
                let res_props = reg_c.io_resources_entry().snapshot_user_properties();
                assert!(res_props.get("Wave7Resource").is_some());

                // IOPMrootDomain power-state queries & entry weak read-lock
                assert_eq!(
                    pm_svc_c.service_entry().map(|e| e.entry_id()),
                    Some(pm_entry_c.entry_id())
                );
                let pm_props = pm_entry_c.snapshot_user_properties();
                assert!(pm_props.get("IOPowerManagement").is_some());

                let mut sleep_scalars = Vec::new();
                let mut out_buf = Vec::new();
                let mut sleep_args = MethodArgs {
                    scalars_in: &[],
                    struct_in: &[],
                    scalars_out: &mut sleep_scalars,
                    struct_out: &mut out_buf,
                };
                pm_uc_c
                    .call_sync(K_PM_GET_SYSTEM_SLEEP_TYPE, &mut sleep_args)
                    .expect("get sleep type");
                assert_eq!(sleep_scalars, vec![1]);

                let mut agg_scalars = Vec::new();
                let mut agg_args = MethodArgs {
                    scalars_in: &[3],
                    struct_in: &[],
                    scalars_out: &mut agg_scalars,
                    struct_out: &mut out_buf,
                };
                pm_uc_c
                    .call_sync(K_PM_GET_AGGRESSIVENESS, &mut agg_args)
                    .expect("get aggressiveness");
                assert_eq!(agg_scalars, vec![42]);

                // RegistryEntry upgrade_self & kobject_port read-lock fast-path
                assert_eq!(node_c.upgrade_self().map(|e| e.entry_id()), Some(node_c.entry_id()));
                let port = node_c.into_service_port();
                assert!(Arc::ptr_eq(&port, &expected_port_c));

                // IODeviceTree:/options & IOPlatformExpertDevice read-lock queries
                let opts = lookup_devicetree_options_entry(reg_c.root()).expect("dt options");
                assert!(opts.get_property("auto-boot?").is_some());
                let pe_props = reg_c.platform_expert_entry().snapshot_user_properties();
                assert!(pe_props.get("IOPlatformUUID").is_some());
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread panicked");
    }
}
