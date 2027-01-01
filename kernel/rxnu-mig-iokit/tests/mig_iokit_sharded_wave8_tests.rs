#![forbid(unsafe_code)]

//! Wave 8 Track 1: 16-shard 64B-aligned `IokitMigServer` (`MIG 2800` connections /
//! iterators / memory entries) & lock-free `AtomicBool`+`IrqRwLock` `DIRHELPER_MKDIR_HOOK`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::thread;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2865_connect_method, build_req_simple_no_args,
    parse_2865_connect_method_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    is_dirhelper_mkdir_hook_registered, mig_iokit_conn_key, mig_iokit_mem_key,
    mig_iokit_shard_index, register_dirhelper_mkdir_hook, IokitMigServer,
    MIG_IOKIT_ITERATOR_NEXT, MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR, MIG_IOKIT_SERVICE_CLOSE,
    MIG_IOKIT_SERVICE_OPEN_EXTENDED, MIG_IOKIT_SHARDS,
};
use rxnu_osserialize::{OsValue, PropMap};

const MIG_DIRHELPER_CREATE: i32 = 47_212;

static DIRHELPER_HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);
static DIRHELPER_LAST_UID: AtomicU32 = AtomicU32::new(0);
static DIRHELPER_SUBDIR_LEN: AtomicUsize = AtomicUsize::new(0);

fn test_dirhelper_hook(uid: u32, subdir: &str) {
    DIRHELPER_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
    DIRHELPER_LAST_UID.store(uid, Ordering::Relaxed);
    DIRHELPER_SUBDIR_LEN.store(subdir.len(), Ordering::Relaxed);
}

static W8_METHODS: [MethodSpec; 1] = [MethodSpec {
    selector: 0,
    scalar_in: CountSpec::Exact(1),
    struct_in: SizeSpec::Any,
    scalar_out: CountSpec::Exact(1),
    struct_out: SizeSpec::Any,
    allow_async: false,
}];

struct W8Client;

impl UserClient for W8Client {
    fn client_class_name(&self) -> &'static str {
        "W8TestClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &W8_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        assert_eq!(selector, 0);
        args.scalars_out.push(args.scalars_in[0].wrapping_mul(3).wrapping_add(7));
        args.struct_out.extend_from_slice(b"W8_OK");
        Ok(())
    }
}

struct W8Service;

impl ServiceInstance for W8Service {
    fn class_name(&self) -> &'static str {
        "W8TestService"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("W8Version", OsValue::u32(8));
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(W8Client))
    }
}

fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn encode_dirhelper_req(remote_port: PortName, reply_port: PortName, subdir: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + subdir.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_DIRHELPER_CREATE,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(subdir.len() as u32).to_le_bytes());
    out.extend_from_slice(subdir.as_bytes());
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_w8_shard_alignment_and_splitmix64_distribution() {
    assert_eq!(MIG_IOKIT_SHARDS, 16);
    assert!(IokitMigServer::connection_shard_alignment() >= 64);
    assert!(IokitMigServer::iterator_shard_alignment() >= 64);
    assert!(IokitMigServer::memory_entry_shard_alignment() >= 64);
    assert_eq!(IokitMigServer::connection_shard_alignment() % 64, 0);
    assert_eq!(IokitMigServer::iterator_shard_alignment() % 64, 0);
    assert_eq!(IokitMigServer::memory_entry_shard_alignment() % 64, 0);

    let mut buckets = [0usize; MIG_IOKIT_SHARDS];
    for pid in 100u32..132 {
        for raw_port in 1u32..17 {
            let key = mig_iokit_conn_key(pid, PortName(raw_port));
            buckets[mig_iokit_shard_index(key)] += 1;
        }
    }
    assert!(
        buckets.iter().all(|&c| c > 0),
        "expected all 16 shards populated: {buckets:?}"
    );
    let total: usize = buckets.iter().sum();
    assert_eq!(total, 512);

    let mut mem_buckets = [0usize; MIG_IOKIT_SHARDS];
    for mem_type in 0u32..128 {
        let key = mig_iokit_mem_key(501, PortName(0x103), mem_type);
        mem_buckets[mig_iokit_shard_index(key)] += 1;
    }
    assert!(
        mem_buckets.iter().all(|&c| c > 0),
        "expected all 16 memory entry shards populated: {mem_buckets:?}"
    );
}

#[test]
fn test_w8_dirhelper_mkdir_hook_lock_free_fast_path() {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(404, 501, false);
    let (boot_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        let bp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Bootstrap(Arc::clone(
                srv.bootstrap_space(),
            ))))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (bp, rp)
    };

    assert!(!is_dirhelper_mkdir_hook_registered());
    let req0 = encode_dirhelper_req(boot_port, reply_port, "com.apple.Finder");
    let reply0 = srv.handle_request_packet(&task, &req0);
    assert_eq!(rd_i32(&reply0, 32), 0);
    assert_eq!(DIRHELPER_HOOK_CALLS.load(Ordering::Relaxed), 0);

    register_dirhelper_mkdir_hook(test_dirhelper_hook);
    assert!(is_dirhelper_mkdir_hook_registered());

    let req1 = encode_dirhelper_req(boot_port, reply_port, "com.apple.WebKit.WebContent");
    let reply1 = srv.handle_request_packet(&task, &req1);
    assert_eq!(rd_i32(&reply1, 32), 0);
    assert_eq!(DIRHELPER_HOOK_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(DIRHELPER_LAST_UID.load(Ordering::Relaxed), 501);
    assert_eq!(
        DIRHELPER_SUBDIR_LEN.load(Ordering::Relaxed),
        "com.apple.WebKit.WebContent".len()
    );
}

#[test]
fn test_w8_concurrent_8_thread_mig_2800_open_method_iterator_close() {
    let reg = IoRegistry::new();
    let parent = RegistryEntry::with_service("W8Parent", "org.rxnu.w8", Arc::new(W8Service));
    let child = RegistryEntry::with_service("W8Child", "org.rxnu.w8.child", Arc::new(W8Service));
    RegistryEntry::attach_child(&parent, child);
    RegistryEntry::attach_child(reg.root(), Arc::clone(&parent));

    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);
    let mut handles = Vec::new();

    for t in 0u32..8 {
        let srv_c = Arc::clone(&srv);
        let parent_c = Arc::clone(&parent);
        handles.push(thread::spawn(move || {
            let pid = 2000 + t;
            let task = MachTaskContext::new(pid, 501, false);
            let (svc_port, task_port, reply_port) = {
                let mut ipc = task.ipc.lock();
                let sp = ipc.insert_send_right(parent_c.into_service_port()).unwrap();
                let tp = ipc
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid: 501 }))
                    .unwrap();
                let rp = ipc.allocate_receive_port();
                (sp, tp, rp)
            };

            let open_req = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
            let open_reply = srv_c.handle_request_packet(&task, &open_req);
            let conn_port = parse_single_port_complex_reply(
                &open_reply,
                MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
            )
            .expect("2862 open failed");
            assert!(conn_port != PortName::NULL);

            for iter in 0u64..32 {
                let input = (t as u64) * 100 + iter;
                let method_req = build_req_2865_connect_method(
                    conn_port,
                    reply_port,
                    0,
                    &[input],
                    &[],
                    0,
                    0,
                    64,
                    1,
                    0,
                    0,
                );
                let method_reply = srv_c.handle_request_packet(&task, &method_req);
                let (inband, scalars, ool_sz) =
                    parse_2865_connect_method_reply(&method_reply).expect("2865 method failed");
                assert_eq!(scalars.as_slice(), &[input.wrapping_mul(3).wrapping_add(7)]);
                assert_eq!(inband.as_slice(), b"W8_OK");
                assert_eq!(ool_sz, 0);
            }

            let iter_req = build_req_simple_no_args(
                MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR,
                svc_port,
                reply_port,
            );
            let iter_reply = srv_c.handle_request_packet(&task, &iter_req);
            let iter_port = parse_single_port_complex_reply(
                &iter_reply,
                MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR + 100,
            )
            .expect("2813 child iterator failed");
            assert!(iter_port != PortName::NULL);

            let next_req =
                build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port);
            let next_reply = srv_c.handle_request_packet(&task, &next_req);
            let child_port =
                parse_single_port_complex_reply(&next_reply, MIG_IOKIT_ITERATOR_NEXT + 100)
                    .expect("2802 iterator_next failed");
            assert!(child_port != PortName::NULL);

            let next_end = srv_c.handle_request_packet(&task, &next_req);
            let end_port =
                parse_single_port_complex_reply(&next_end, MIG_IOKIT_ITERATOR_NEXT + 100)
                    .expect("2802 end failed");
            assert_eq!(end_port, PortName::NULL);

            let close_req =
                build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, conn_port, reply_port);
            let close_reply = srv_c.handle_request_packet(&task, &close_req);
            assert_eq!(rd_i32(&close_reply, 32), 0);
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    assert_eq!(srv.active_connections_count(), 0);
    assert_eq!(srv.active_iterators_count(), 8);
}
