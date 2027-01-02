#![forbid(unsafe_code)]

//! Wave 36 Track 9 (Phase 247): Zero-`IrqSpinLock` & zero-`rw_write` verification for
//! read-only `IokitMigServer` (`MIG 2800`) routines plus 8-thread `Barrier` concurrent
//! multi-client property/matching/method contention stress across 16 shards.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::{Barrier, Mutex};
use std::thread;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2865_connect_method, build_req_simple_no_args,
    parse_2865_connect_method_reply, parse_2871_entry_id_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_IOKIT_ITERATOR_NEXT, MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR,
    MIG_IOKIT_REGISTRY_ENTRY_GET_ID, MIG_IOKIT_SERVICE_CLOSE, MIG_IOKIT_SERVICE_OPEN_EXTENDED,
};
use rxnu_osserialize::{OsValue, PropMap};

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

static W36_METHODS: [MethodSpec; 1] = [MethodSpec {
    selector: 0,
    scalar_in: CountSpec::Exact(1),
    struct_in: SizeSpec::Exact(0),
    scalar_out: CountSpec::Exact(2),
    struct_out: SizeSpec::Exact(0),
    allow_async: false,
}];

struct PureReadUserClient {
    base_val: IrqRwLock<u64>,
    label: IrqRwLock<String>,
}

impl PureReadUserClient {
    fn new(base: u64, label: &str) -> Self {
        Self {
            base_val: IrqRwLock::new(base),
            label: IrqRwLock::new(String::from(label)),
        }
    }
}

impl UserClient for PureReadUserClient {
    fn client_class_name(&self) -> &'static str {
        "W36PureReadClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &W36_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        if selector != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let base = *self.base_val.read();
        let label_len = self.label.read().len() as u64;
        let x = args.scalars_in[0];
        args.scalars_out.push(base.wrapping_add(x.wrapping_mul(7)));
        args.scalars_out.push(label_len);
        Ok(())
    }
}

struct PureReadService {
    base: u64,
    label: &'static str,
}

impl ServiceInstance for PureReadService {
    fn class_name(&self) -> &'static str {
        "W36PureReadService"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("W36Label", OsValue::string(self.label));
        out.insert("W36Base", OsValue::u64(self.base));
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(PureReadUserClient::new(self.base, self.label)))
    }
}

fn setup_fixture(
    pid: u32,
    base: u64,
) -> (
    Arc<IokitMigServer>,
    Arc<MachTaskContext>,
    Arc<RegistryEntry>,
    PortName,
    PortName,
    PortName,
) {
    let reg = IoRegistry::new();
    let svc = RegistryEntry::with_service(
        "W36RootSvc",
        "org.rxnu.w36",
        Arc::new(PureReadService {
            base,
            label: "darwin25-w36",
        }),
    );
    let child = RegistryEntry::with_service(
        "W36ChildSvc",
        "org.rxnu.w36.child",
        Arc::new(PureReadService {
            base: base + 1,
            label: "child",
        }),
    );
    RegistryEntry::attach_child(&svc, child);
    RegistryEntry::attach_child(reg.root(), Arc::clone(&svc));

    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(pid, 501, false);
    let (svc_port, task_port, reply_port) = {
        let mut ipc = task.ipc.write();
        let sp = ipc.insert_send_right(svc.into_service_port()).unwrap();
        let tp = ipc
            .insert_send_right(IpcPort_task(pid, 501))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (sp, tp, rp)
    };
    // Warm up one-time task registration before measuring steady-state lock stats.
    let warm_req = build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port);
    let _ = srv.handle_request_packet(&task, &warm_req);
    (srv, task, svc, svc_port, task_port, reply_port)
}

#[allow(non_snake_case)]
fn IpcPort_task(pid: u32, uid: u32) -> Arc<rxnu_mach::IpcPort> {
    rxnu_mach::IpcPort::new_kobject(KernelObject::Task { pid, uid })
}

fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[test]
fn w36_t9_registry_entry_get_id_zero_spin_zero_write() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (srv, task, svc, svc_port, _task_port, reply_port) = setup_fixture(36001, 42);
    let req = build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port);

    let before = snapshot_lock_stats();
    let reply = srv.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert_eq!(parse_2871_entry_id_reply(&reply).unwrap(), svc.entry_id());
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert_eq!(stat_delta(before.rw_write_contended, after.rw_write_contended), 0);
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 1);
}

#[test]
fn w36_t9_connect_method_scalar_read_zero_spin_zero_write() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (srv, task, _svc, svc_port, task_port, reply_port) = setup_fixture(36002, 100);
    let open_req = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
    let open_reply = srv.handle_request_packet(&task, &open_req);
    let conn_port = parse_single_port_complex_reply(&open_reply, MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100)
        .expect("2862 open failed");

    let req = build_req_2865_connect_method(
        conn_port,
        reply_port,
        0,
        &[11],
        &[],
        0,
        0,
        0,
        2,
        0,
        0,
    );

    let before = snapshot_lock_stats();
    let reply = srv.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    let (inband, scalars, ool_sz) = parse_2865_connect_method_reply(&reply).expect("2865 reply");
    assert!(inband.is_empty());
    assert_eq!(ool_sz, 0);
    assert_eq!(scalars.as_slice(), &[100 + 11 * 7, "darwin25-w36".len() as u64]);

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert_eq!(stat_delta(before.rw_write_contended, after.rw_write_contended), 0);
    assert!(stat_delta(before.rw_read_fast + before.rw_read_contended, after.rw_read_fast + after.rw_read_contended) >= 1);
}

#[test]
fn w36_t9_registry_entry_property_read_zero_spin_zero_write() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (_srv, _task, svc, _svc_port, _task_port, _reply_port) = setup_fixture(36003, 77);

    let before = snapshot_lock_stats();
    let label = svc.get_property("W36Label");
    let base = svc.get_property("W36Base");
    let after = snapshot_lock_stats();

    assert_eq!(label, Some(OsValue::string("darwin25-w36")));
    assert_eq!(base, Some(OsValue::u64(77)));
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert_eq!(stat_delta(before.rw_write_contended, after.rw_write_contended), 0);
}

#[test]
fn w36_t9_8thread_barrier_concurrent_mig_2871_and_2865_scalar_reads() {
    let reg = IoRegistry::new();
    let svc = RegistryEntry::with_service(
        "W36SharedSvc",
        "org.rxnu.w36.shared",
        Arc::new(PureReadService {
            base: 1000,
            label: "shared-rw-8t",
        }),
    );
    let expected_id = svc.entry_id();
    RegistryEntry::attach_child(reg.root(), Arc::clone(&svc));

    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for t in 0u32..8 {
        let srv_c = Arc::clone(&srv);
        let svc_c = Arc::clone(&svc);
        let bar_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 36100 + t;
            let task = MachTaskContext::new(pid, 501, false);
            let (svc_port, task_port, reply_port) = {
                let mut ipc = task.ipc.write();
                let sp = ipc.insert_send_right(svc_c.into_service_port()).unwrap();
                let tp = ipc.insert_send_right(IpcPort_task(pid, 501)).unwrap();
                let rp = ipc.allocate_receive_port();
                (sp, tp, rp)
            };
            let open_req = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
            let open_reply = srv_c.handle_request_packet(&task, &open_req);
            let conn_port =
                parse_single_port_complex_reply(&open_reply, MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100)
                    .expect("2862 open failed");

            let id_req = build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port);
            bar_c.wait();

            for i in 0u64..64 {
                let id_rep = srv_c.handle_request_packet(&task, &id_req);
                assert_eq!(parse_2871_entry_id_reply(&id_rep).unwrap(), expected_id);

                let x = (t as u64) * 1000 + i;
                let m_req = build_req_2865_connect_method(
                    conn_port, reply_port, 0, &[x], &[], 0, 0, 0, 2, 0, 0,
                );
                let m_rep = srv_c.handle_request_packet(&task, &m_req);
                let (inband, scalars, ool_sz) =
                    parse_2865_connect_method_reply(&m_rep).expect("2865 failed");
                assert!(inband.is_empty());
                assert_eq!(ool_sz, 0);
                assert_eq!(
                    scalars.as_slice(),
                    &[1000 + x * 7, "shared-rw-8t".len() as u64]
                );
            }

            let close_req = build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, conn_port, reply_port);
            let close_rep = srv_c.handle_request_packet(&task, &close_req);
            assert_eq!(rd_i32(&close_rep, 32), 0);
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    assert_eq!(srv.active_connections_count(), 0);
}

#[test]
fn w36_t9_8thread_barrier_concurrent_child_iterator_and_property_queries() {
    let reg = IoRegistry::new();
    let parent = RegistryEntry::with_service(
        "W36Parent",
        "org.rxnu.w36.parent",
        Arc::new(PureReadService {
            base: 50,
            label: "parent-node",
        }),
    );
    let child = RegistryEntry::with_service(
        "W36Child",
        "org.rxnu.w36.child",
        Arc::new(PureReadService {
            base: 51,
            label: "child-node",
        }),
    );
    RegistryEntry::attach_child(&parent, child);
    RegistryEntry::attach_child(reg.root(), Arc::clone(&parent));

    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for t in 0u32..8 {
        let srv_c = Arc::clone(&srv);
        let parent_c = Arc::clone(&parent);
        let bar_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 36200 + t;
            let task = MachTaskContext::new(pid, 501, false);
            let (svc_port, reply_port) = {
                let mut ipc = task.ipc.write();
                let sp = ipc.insert_send_right(parent_c.into_service_port()).unwrap();
                let rp = ipc.allocate_receive_port();
                (sp, rp)
            };
            bar_c.wait();

            for _ in 0..16 {
                assert_eq!(parent_c.get_property("W36Label"), Some(OsValue::string("parent-node")));
                let iter_req = build_req_simple_no_args(
                    MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR,
                    svc_port,
                    reply_port,
                );
                let iter_rep = srv_c.handle_request_packet(&task, &iter_req);
                let iter_port = parse_single_port_complex_reply(
                    &iter_rep,
                    MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR + 100,
                )
                .expect("2813 failed");
                assert!(iter_port != PortName::NULL);

                let next_req =
                    build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port);
                let c_port = parse_single_port_complex_reply(
                    &srv_c.handle_request_packet(&task, &next_req),
                    MIG_IOKIT_ITERATOR_NEXT + 100,
                )
                .expect("2802 child failed");
                assert!(c_port != PortName::NULL);

                let end_port = parse_single_port_complex_reply(
                    &srv_c.handle_request_packet(&task, &next_req),
                    MIG_IOKIT_ITERATOR_NEXT + 100,
                )
                .expect("2802 end failed");
                assert_eq!(end_port, PortName::NULL);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    assert_eq!(srv.active_iterators_count(), 8 * 16);
}

#[test]
fn w36_t9_invalid_selector_returns_error_zero_spin() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (srv, task, _svc, svc_port, task_port, reply_port) = setup_fixture(36006, 9);
    let open_req = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
    let conn_port = parse_single_port_complex_reply(
        &srv.handle_request_packet(&task, &open_req),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .expect("2862 open failed");

    let mut raw = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: conn_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2865,
    }
    .encode(&mut raw);
    raw.extend_from_slice(&NDR_RECORD_X86_64);
    raw.extend_from_slice(&99u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    finalize_mach_msg_size(&mut raw);

    let before = snapshot_lock_stats();
    let rep = srv.handle_request_packet(&task, &raw);
    let after = snapshot_lock_stats();

    assert_ne!(rd_i32(&rep, 32), 0);
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
}
