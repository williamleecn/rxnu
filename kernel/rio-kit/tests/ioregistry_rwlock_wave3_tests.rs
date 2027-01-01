#![forbid(unsafe_code)]

//! Wave 3 Track 5: `IoRegistry` & `RegistryEntry` `IrqRwLock` read-concurrency regression tests.

use std::sync::Arc;
use std::thread;

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance};
use rxnu_osserialize::{OsValue, PropMap};

struct DummyService {
    name: &'static str,
}

impl ServiceInstance for DummyService {
    fn class_name(&self) -> &'static str {
        self.name
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("DynamicProp", OsValue::u64(42));
    }
}

#[test]
fn ioregistry_rwlock_concurrent_reads_and_mutations() {
    let reg = IoRegistry::new();
    let svc = Arc::new(DummyService {
        name: "Wave3TestService",
    });
    let node = RegistryEntry::with_service("Wave3Node", "org.rxnu.test.wave3", svc);
    node.set_property("StaticKey", OsValue::string("StaticVal"));
    RegistryEntry::attach_child(reg.root(), Arc::clone(&node));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let reg_c = Arc::clone(&reg);
        let node_c = Arc::clone(&node);
        handles.push(thread::spawn(move || {
            for _ in 0..64 {
                assert!(node_c.parent().is_some());
                assert!(!reg_c.root().children().is_empty());
                assert!(node_c.service_instance().is_some());
                assert!(!node_c.superclasses().is_empty());
                let props = node_c.snapshot_user_properties();
                assert!(props.get("StaticKey").is_some());
                assert!(props.get("DynamicProp").is_some());
                assert!(node_c.lookup_service_property("StaticKey").is_some());
                let mut dict = PropMap::new();
                dict.insert("IOProviderClass", OsValue::string("Wave3TestService"));
                let _iter = reg_c.find_matching_services(&dict.into_os_value());
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread panicked");
    }

    assert!(reg.root().detach_child(&node));
    assert!(node.parent().is_none());
}
