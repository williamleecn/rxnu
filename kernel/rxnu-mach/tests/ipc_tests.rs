#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::Ordering;
use rxnu_mach::*;

use core::sync::atomic::AtomicUsize;

struct DummyClient(Arc<AtomicUsize>);
impl KObjectOps for DummyClient {
    fn type_name(&self) -> &'static str {
        "DummyUserClient"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn on_no_senders(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn test_generational_aba_protection_and_no_senders_cleanup() {
    let closed_count = Arc::new(AtomicUsize::new(0));
    let mut space = IpcSpace::new(101);

    let port1 = IpcPort::new_kobject(KernelObject::IoUserClient(Arc::new(DummyClient(
        Arc::clone(&closed_count),
    ))));
    let name1 = space.insert_send_right(Arc::clone(&port1)).unwrap();
    let name1_dup = space.insert_send_right(port1).unwrap();
    assert_eq!(name1, name1_dup);

    space.deallocate_port(name1).unwrap();
    assert_eq!(closed_count.load(Ordering::SeqCst), 0);
    space.deallocate_port(name1).unwrap();
    assert_eq!(closed_count.load(Ordering::SeqCst), 1);

    let recv_new = space.allocate_receive_port();
    assert_eq!(recv_new.slot_index(), name1.slot_index());
    assert_ne!(recv_new.generation(), name1.generation());
    assert_eq!(space.lookup_send(name1).err(), Some(KernReturn::InvalidName));
}

#[test]
fn test_cross_task_bootstrap_ipc() {
    let boot = BootstrapSpace::new();
    let mut task_a = IpcSpace::new(1);
    let mut task_b = IpcSpace::new(2);

    let rcv_a = task_a.allocate_receive_port();
    let shared_port = task_a.lookup_receive_or_send(rcv_a).unwrap();
    boot.register("org.rxnu.test", shared_port).unwrap();

    let looked_up = boot.look_up("org.rxnu.test").unwrap();
    let send_b = task_b.insert_send_right(looked_up).unwrap();
    task_b
        .post_message(
            send_b,
            MachMessage {
                msgh_bits: 0x13,
                msgh_id: 9001,
                remote_port: send_b,
                local_port: PortName::NULL,
                payload: alloc::vec![0x42, 0x99],
            },
        )
        .unwrap();

    let got = task_a.try_recv_message(rcv_a).unwrap().unwrap();
    assert_eq!(got.msgh_id, 9001);
    assert_eq!(got.payload, alloc::vec![0x42, 0x99]);
}

#[test]
fn test_xnu_mach_port_make_lock_owner_invariant_and_context() {
    let mut space = IpcSpace::new(400);
    for slot_idx in 0..32usize {
        let p = space.allocate_receive_port();
        // `osfmk/ipc/ipc_entry.h` & `libdispatch` `_dispatch_lock_owner`:
        assert_eq!(p.raw() & 0x03, 0x03);
        assert_eq!((p.raw() & 0xFFFF_FFFC) | 0x03, p.raw());
        assert_eq!((p.raw() >> 8) as usize, slot_idx + 1);
        let obj = space.lookup_receive_or_send(p).unwrap();
        obj.set_context(0xDEAD_BEEF_0000_0000 | (slot_idx as u64));
        assert_eq!(obj.context(), 0xDEAD_BEEF_0000_0000 | (slot_idx as u64));
    }
}
