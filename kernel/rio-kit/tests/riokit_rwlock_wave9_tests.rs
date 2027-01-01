#![forbid(unsafe_code)]

use rio_kit::diskimages2::{
    publish_apple_disk_images_controller, DiDeviceIoUserClient, DI2_CREATE_DEVICE_IN_SIZE,
    DI2_CREATE_DEVICE_OUT_SIZE, DI2_DEVICE_CLASS_NAME,
};
use rio_kit::{
    publish_io_hdix_controller, Bus, BusManager, Driver, IoRegistry, MethodArgs, ServiceInstance,
    TaskCredentials,
};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use std::sync::{Arc, Barrier};

struct DummyBus;
struct DummyDev(u32);
struct DummyDrv;
struct DummySvc;

impl ServiceInstance for DummySvc {
    fn class_name(&self) -> &'static str {
        "DummySvc"
    }
}

impl Bus for DummyBus {
    const NAME: &'static str = "DummyBus";
    const PROVIDER_CLASS: &'static str = "DummyDevice";
    type Device = DummyDev;
    type MatchRule = u32;

    fn matches(&self, dev: &Self::Device, rule: &Self::MatchRule) -> bool {
        dev.0 == *rule
    }
    fn device_name(&self, dev: &Self::Device) -> String {
        format!("dev-{}", dev.0)
    }
    fn populate_bus_properties(&self, dev: &Self::Device, props: &mut PropMap) {
        props.insert("dev-id", OsValue::u64(dev.0 as u64));
    }
}

impl Driver<DummyBus> for DummyDrv {
    fn driver_name(&self) -> &'static str {
        "DummyDrv"
    }
    fn bundle_id(&self) -> &'static str {
        "com.example.dummy"
    }
    fn match_rules(&self) -> &[u32] {
        &[1, 2, 3, 4]
    }
    fn probe(&self, _dev: &Arc<DummyDev>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        Ok(Arc::new(DummySvc))
    }
}

#[test]
fn test_iobus_rwlock_and_lockfree_counts_8_threads() {
    let reg = IoRegistry::new();
    let mgr = BusManager::new(DummyBus, &reg);
    assert_eq!(mgr.device_count(), 0);
    assert_eq!(mgr.driver_count(), 0);

    let _ = mgr.register_driver(Arc::new(DummyDrv));
    assert_eq!(mgr.driver_count(), 1);
    for i in 1..=4 {
        let _ = mgr.add_device(DummyDev(i));
    }
    assert_eq!(mgr.device_count(), 4);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let b = Arc::clone(&barrier);
        let m = Arc::clone(&mgr);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for iter in 0..200u32 {
                assert!(m.device_count() >= 4);
                assert_eq!(m.driver_count(), 1);
                if iter % 50 == 0 {
                    let _ = m.add_device(DummyDev(100 + tid * 10 + iter / 50));
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("thread panicked");
    }
    assert_eq!(mgr.device_count(), 4 + 8 * 4);
    assert_eq!(mgr.driver_count(), 1);
}

#[test]
fn test_hdix_and_diskimages2_rwlock_8_thread_property_and_session_reads() {
    let reg = IoRegistry::new();
    let hdix_entry = publish_io_hdix_controller(&reg);
    let di2_ctrl = publish_apple_disk_images_controller(&reg);

    let creds = TaskCredentials::KERNEL_SELF;
    let hdix_svc = hdix_entry.service_instance().expect("hdix svc");
    let mut props = Vec::new();
    props.push(("rxnu-test".to_string(), OsValue::u64(42)));
    hdix_svc
        .set_properties(&creds, &OsValue::Dict(props))
        .expect("set_properties");

    let ctrl_uc = di2_ctrl
        .service_instance()
        .expect("ctrl svc")
        .new_user_client(&creds, 0, None)
        .expect("ctrl uc");
    let mut create_in = vec![0u8; DI2_CREATE_DEVICE_IN_SIZE];
    create_in[0..4].copy_from_slice(&9u32.to_le_bytes());
    create_in[7] = 1;
    create_in[8..16].copy_from_slice(&1024u64.to_le_bytes());
    create_in[16..20].copy_from_slice(&512u32.to_le_bytes());
    let mut create_out = vec![0u8; DI2_CREATE_DEVICE_OUT_SIZE];
    let mut scalars_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in: &[],
        struct_in: &create_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut create_out,
    };
    ctrl_uc.call_sync(0, &mut args).expect("createDevice");
    let dev_id = u64::from_le_bytes(create_out[0..8].try_into().unwrap());
    let dev_entry = di2_ctrl
        .children()
        .into_iter()
        .find(|c| c.entry_id() == dev_id && c.class_name() == DI2_DEVICE_CLASS_NAME)
        .expect("device entry");
    let dev_svc = dev_entry.service_instance().expect("dev svc");
    let dev_uc = dev_svc
        .new_user_client(&creds, 0, None)
        .expect("dev uc");
    assert_eq!(dev_uc.service_entry().unwrap().entry_id(), dev_id);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hdix_svc);
        let d = Arc::clone(&dev_svc);
        let u = Arc::clone(&dev_uc);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..200 {
                let mut pm = PropMap::new();
                h.export_properties(&mut pm);
                assert_eq!(pm.get("rxnu-test"), Some(&OsValue::u64(42)));
                let mut dm = PropMap::new();
                d.export_properties(&mut dm);
                assert!(dm.get("IOName").is_some());
                assert!(d.wait_quiet(1).is_ok());
                assert!(u.service_entry().is_some());
            }
        }));
    }
    for h in handles {
        h.join().expect("thread panicked");
    }
    let _ = core::mem::size_of::<DiDeviceIoUserClient>();
}
