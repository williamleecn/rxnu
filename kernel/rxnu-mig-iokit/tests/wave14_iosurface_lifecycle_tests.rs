#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M248-M249`, `v49.0.0` GA) External Integration Tests:
//! 1. `IoSurfaceMachPortKObject::on_no_senders` -> `UserClient::release_mach_port_token(token)`
//!    when all send rights to an `IOSurfaceCreateMachPort` (`sel=35/13`) port are destroyed.
//! 2. `sel == 34` (`IOSurfaceRootUserClient::lookupFromMachPort`) + `sel == 4` `IOSURFACE_TASK_VA_CACHE`
//!    VA lookup/reuse (`(pix_va, st_va, ts_va)`) without duplicate mappings across repeated lookups.
//! 3. `cleanup_iosurface_va_cache_for_pid(pid)` process-exit eviction while preserving `WindowServer`'s
//!    active mapped VAs across `sel == 1`.
//! 4. `IOPMrootDomain` / `RootDomainUserClient::client_close` dead notification port pruning across 9 GUI app launches.
//! 5. `vm_mig` (`vm_memory_entry_mig` `pub use` re-export) & `launchd_mach_mig` (`mach_port_space_mig`) split parity.

use std::sync::{Arc, Mutex};

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, ServiceInstance, SharedMemGrant, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2865_connect_method,
    build_req_2867_set_notification_port, build_req_2881_matching_bin, build_req_simple_no_args,
    parse_2865_connect_method_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    cleanup_iosurface_va_cache_for_pid, iosurface_va_cache_count_for_pid, vm_memory_entry_mig,
    vm_mig, IokitMigServer, MIG_IOKIT_ITERATOR_NEXT, MIG_IOKIT_SERVICE_CLOSE,
    MIG_MACH_PORT_DEALLOCATE, MIG_MACH_PORT_GET_CONTEXT, MIG_MACH_VM_ALLOCATE, MIG_MACH_VM_MAP,
    MIG_MACH_VM_REGION_RECURSE,
};
use rxnu_osserialize::{encode_binary, OsValue};

const fn ios_spec(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    }
}

static LIFECYCLE_IOSURFACE_METHODS: [MethodSpec; 6] = [
    ios_spec(0),
    ios_spec(1),
    ios_spec(4),
    ios_spec(13),
    ios_spec(34),
    ios_spec(35),
];

struct LifecycleIoSurfaceSvc {
    released_tokens: Arc<Mutex<Vec<u64>>>,
}

impl ServiceInstance for LifecycleIoSurfaceSvc {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(LifecycleIoSurfaceUc {
            released_tokens: Arc::clone(&self.released_tokens),
        }))
    }
}

struct LifecycleIoSurfaceUc {
    released_tokens: Arc<Mutex<Vec<u64>>>,
}

impl LifecycleIoSurfaceUc {
    fn emit_client_data(sid: u32, struct_out: &mut Vec<u8>) {
        let mut out = vec![0u8; 0xE8];
        out[0x18..0x1C].copy_from_slice(&sid.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&8192u64.to_le_bytes());
        struct_out.extend_from_slice(&out);
    }
}

impl UserClient for LifecycleIoSurfaceUc {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &LIFECYCLE_IOSURFACE_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 => {
                let sid = args.scalars_in.first().copied().unwrap_or(41) as u32;
                Self::emit_client_data(sid, args.struct_out);
                Ok(())
            }
            1 => Ok(()),
            4 => {
                let sid = args.scalars_in.first().copied().unwrap_or(0) as u32;
                if sid == 0 {
                    return Err(KernReturn::IoNotFound);
                }
                Self::emit_client_data(sid, args.struct_out);
                Ok(())
            }
            13 | 35 => {
                let sid = args.scalars_in.first().copied().unwrap_or(0) & 0xFFFF_FFFF;
                if sid == 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                let tag = if selector == 35 {
                    0x494F_5335_0000_0000u64
                } else {
                    0x494F_5331_0000_0000u64
                };
                args.scalars_out.push(tag | sid);
                Ok(())
            }
            34 => {
                let tok = args.scalars_in.first().copied().unwrap_or(0);
                let prefix = tok & 0xFFFF_FFFF_0000_0000;
                if prefix != 0x494F_5335_0000_0000 && prefix != 0x494F_5331_0000_0000 {
                    return Err(KernReturn::IoNotFound);
                }
                let sid = (tok & 0xFFFF_FFFF) as u32;
                Self::emit_client_data(sid, args.struct_out);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let sid = (memory_type & 0x3FFF_FFFF) as u64;
        if sid == 0 {
            return Err(KernReturn::IoNotFound);
        }
        let base = 0xB400_0000u64 + (sid << 16);
        let frames = if (memory_type & 0x8000_0000) != 0 {
            vec![base + 0x2000]
        } else if (memory_type & 0x4000_0000) != 0 {
            vec![base + 0x3000]
        } else {
            vec![base, base + 0x1000]
        };
        Ok(SharedMemGrant::new(frames, true))
    }

    fn release_mach_port_token(&self, token: u64) {
        self.released_tokens.lock().unwrap().push(token);
    }
}

fn setup_task_ports(task: &Arc<MachTaskContext>) -> (PortName, PortName, PortName) {
    let mut ipc = task.ipc.lock();
    let host_p = ipc
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let self_p = ipc
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: task.pid,
            uid: task.uid,
        }))
        .unwrap();
    let reply_p = ipc.allocate_receive_port();
    (host_p, self_p, reply_p)
}

fn open_service_by_class(
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    host_p: PortName,
    self_p: PortName,
    reply_p: PortName,
    class_name: &str,
) -> PortName {
    let dict = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string(class_name),
    )]);
    let bin = encode_binary(&dict).unwrap();
    let rep_m = srv.handle_request_packet(task, &build_req_2881_matching_bin(host_p, reply_p, &bin));
    let iter_p = parse_single_port_complex_reply(&rep_m, 2981).unwrap();
    let rep_n = srv.handle_request_packet(
        task,
        &build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_p, reply_p),
    );
    let svc_p = parse_single_port_complex_reply(&rep_n, 2902).unwrap();
    assert_ne!(svc_p, PortName::NULL);
    let rep_o =
        srv.handle_request_packet(task, &build_req_2862_service_open(svc_p, self_p, reply_p, 0));
    let conn_p = parse_single_port_complex_reply(&rep_o, 2962).unwrap();
    let _ = srv.handle_request_packet(
        task,
        &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, iter_p, reply_p),
    );
    let _ = srv.handle_request_packet(
        task,
        &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, svc_p, reply_p),
    );
    conn_p
}

fn build_u32_mig_req(msgh_id: i32, target: PortName, reply: PortName, val: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&val.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn read_client_data_vas(bytes: &[u8]) -> (u64, u64, u64) {
    let pix = u64::from_le_bytes(bytes[0x00..0x08].try_into().unwrap());
    let st = u64::from_le_bytes(bytes[0x08..0x10].try_into().unwrap());
    let ts = u64::from_le_bytes(bytes[0x10..0x18].try_into().unwrap());
    (pix, st, ts)
}

#[test]
fn test_wave14_iosurface_mach_port_on_no_senders_sel34_va_reuse_and_pid_cleanup() {
    let released = Arc::new(Mutex::new(Vec::new()));
    let reg = IoRegistry::new();
    reg.root().publish_child(Arc::new(LifecycleIoSurfaceSvc {
        released_tokens: Arc::clone(&released),
    }));
    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));

    let app_pid = 14_501u32;
    let ws_pid = 14_088u32;
    cleanup_iosurface_va_cache_for_pid(app_pid);
    cleanup_iosurface_va_cache_for_pid(ws_pid);

    let app_task = MachTaskContext::new(app_pid, 501, false);
    let ws_task = MachTaskContext::new(ws_pid, 88, false);
    let (app_host, app_self, app_reply) = setup_task_ports(&app_task);
    let (ws_host, ws_self, ws_reply) = setup_task_ports(&ws_task);

    let app_conn =
        open_service_by_class(&srv, &app_task, app_host, app_self, app_reply, "IOSurfaceRoot");
    let ws_conn =
        open_service_by_class(&srv, &ws_task, ws_host, ws_self, ws_reply, "IOSurfaceRoot");

    let rep_create = srv.handle_request_packet(
        &app_task,
        &build_req_2865_connect_method(app_conn, app_reply, 0, &[42], &[], 0, 0, 0xE8, 0, 0, 0),
    );
    let (app_cd, _, _) = parse_2865_connect_method_reply(&rep_create).unwrap();
    let (app_pix_va, app_st_va, app_ts_va) = read_client_data_vas(&app_cd);
    assert_ne!(app_pix_va, 0);
    assert_ne!(app_st_va, 0);
    assert_ne!(app_ts_va, 0);
    assert_eq!(iosurface_va_cache_count_for_pid(app_pid), 1);

    let rep_mp35 = srv.handle_request_packet(
        &app_task,
        &build_req_2865_connect_method(app_conn, app_reply, 35, &[42], &[], 0, 0, 0, 1, 0, 0),
    );
    let (_, sc_35, _) = parse_2865_connect_method_reply(&rep_mp35).unwrap();
    let app_surf_port35 = PortName(sc_35[0] as u32);

    let rep_mp13 = srv.handle_request_packet(
        &app_task,
        &build_req_2865_connect_method(app_conn, app_reply, 13, &[42], &[], 0, 0, 0, 1, 0, 0),
    );
    let (_, sc_13, _) = parse_2865_connect_method_reply(&rep_mp13).unwrap();
    let app_surf_port13 = PortName(sc_13[0] as u32);

    let shared_port_obj = app_task.ipc.lock().lookup_send(app_surf_port35).unwrap();
    let ws_surf_port35 = ws_task.ipc.lock().insert_send_right(shared_port_obj).unwrap();

    // Sole-holder `app_surf_port13` deallocate fires `on_no_senders` immediately.
    let _ = srv.handle_request_packet(
        &app_task,
        &build_u32_mig_req(
            MIG_MACH_PORT_DEALLOCATE,
            app_self,
            app_reply,
            app_surf_port13.raw(),
        ),
    );
    assert_eq!(
        *released.lock().unwrap(),
        vec![0x494F_5331_0000_0000u64 | 42]
    );

    // App deallocates its send right to `port35`; WindowServer still holds one, so no release yet.
    let _ = srv.handle_request_packet(
        &app_task,
        &build_u32_mig_req(
            MIG_MACH_PORT_DEALLOCATE,
            app_self,
            app_reply,
            app_surf_port35.raw(),
        ),
    );
    assert_eq!(released.lock().unwrap().len(), 1);

    // WindowServer calls `sel = 34` twice + `sel = 4` once: all three reuse identical `(pix, st, ts)` VAs!
    let rep_ws34_a = srv.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            ws_conn,
            ws_reply,
            34,
            &[ws_surf_port35.raw() as u64],
            &[],
            0,
            0,
            0xE8,
            0,
            0,
            0,
        ),
    );
    let (ws_cd_a, _, _) = parse_2865_connect_method_reply(&rep_ws34_a).unwrap();
    let ws_vas_a = read_client_data_vas(&ws_cd_a);
    assert_ne!(ws_vas_a.0, 0);

    let rep_ws34_b = srv.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(
            ws_conn,
            ws_reply,
            34,
            &[ws_surf_port35.raw() as u64],
            &[],
            0,
            0,
            0xE8,
            0,
            0,
            0,
        ),
    );
    let (ws_cd_b, _, _) = parse_2865_connect_method_reply(&rep_ws34_b).unwrap();
    assert_eq!(read_client_data_vas(&ws_cd_b), ws_vas_a);

    let rep_ws4 = srv.handle_request_packet(
        &ws_task,
        &build_req_2865_connect_method(ws_conn, ws_reply, 4, &[42], &[], 0, 0, 0xE8, 0, 0, 0),
    );
    let (ws_cd_4, _, _) = parse_2865_connect_method_reply(&rep_ws4).unwrap();
    assert_eq!(read_client_data_vas(&ws_cd_4), ws_vas_a);
    assert_eq!(iosurface_va_cache_count_for_pid(ws_pid), 1);

    // WindowServer deallocates last send right -> `on_no_senders` releases `0x494F_5335_0000_002A`!
    let _ = srv.handle_request_packet(
        &ws_task,
        &build_u32_mig_req(
            MIG_MACH_PORT_DEALLOCATE,
            ws_self,
            ws_reply,
            ws_surf_port35.raw(),
        ),
    );
    assert_eq!(
        *released.lock().unwrap(),
        vec![0x494F_5331_0000_0000u64 | 42, 0x494F_5335_0000_0000u64 | 42]
    );

    cleanup_iosurface_va_cache_for_pid(app_pid);
    assert_eq!(iosurface_va_cache_count_for_pid(app_pid), 0);
    assert_eq!(iosurface_va_cache_count_for_pid(ws_pid), 1);
    assert!(ws_task.vm.lock().query_vm_region(ws_vas_a.0).is_some());

    cleanup_iosurface_va_cache_for_pid(ws_pid);
    assert_eq!(iosurface_va_cache_count_for_pid(ws_pid), 0);
}

#[test]
fn test_wave14_iopm_root_domain_dead_notify_port_pruning_across_9_app_launches() {
    let reg = IoRegistry::new();
    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let pm = reg.pm_root_domain_service();

    let daemon_task = MachTaskContext::new(14_010, 0, true);
    let (d_host, d_self, d_reply) = setup_task_ports(&daemon_task);
    let d_conn =
        open_service_by_class(&srv, &daemon_task, d_host, d_self, d_reply, "IOPMrootDomain");
    let d_notify = daemon_task.ipc.lock().allocate_receive_port();
    let _ = daemon_task.ipc.lock().make_send_from_receive(d_notify);
    let _ = srv.handle_request_packet(
        &daemon_task,
        &build_req_2867_set_notification_port(d_conn, d_notify, d_reply, 0, 0xDAEA_0001),
    );
    assert_eq!(pm.notify_port_count(), 1);

    for i in 0..9u32 {
        let app_task = MachTaskContext::new(14_600 + i, 501, false);
        let (a_host, a_self, a_reply) = setup_task_ports(&app_task);
        let a_conn =
            open_service_by_class(&srv, &app_task, a_host, a_self, a_reply, "IOPMrootDomain");
        let a_notify = app_task.ipc.lock().allocate_receive_port();
        let _ = app_task.ipc.lock().make_send_from_receive(a_notify);
        let _ = srv.handle_request_packet(
            &app_task,
            &build_req_2867_set_notification_port(a_conn, a_notify, a_reply, 0, 0xA000 + i as u64),
        );
        assert_eq!(pm.notify_port_count(), 2);

        if (i & 1) == 0 {
            let _ = app_task.ipc.lock().destruct_port(a_notify, -1);
            let _ = srv.handle_request_packet(
                &app_task,
                &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, a_conn, a_reply),
            );
        } else {
            app_task.ipc.lock().teardown_all_rights();
        }
        assert_eq!(pm.notify_port_count(), 1);
        assert_eq!(pm.open_client_count(), 1);
    }

    daemon_task.ipc.lock().teardown_all_rights();
    assert_eq!(pm.notify_port_count(), 0);
    assert_eq!(pm.open_client_count(), 0);
}

#[test]
fn test_wave14_vm_memory_entry_and_mach_port_space_mig_split_parity() {
    assert_eq!(
        vm_mig::MAP_MEM_VM_COPY_MASK,
        vm_memory_entry_mig::MAP_MEM_VM_COPY_MASK
    );
    assert_eq!(
        vm_mig::VM_PURGABLE_NONVOLATILE,
        vm_memory_entry_mig::VM_PURGABLE_NONVOLATILE
    );
    assert_eq!(vm_mig::MIG_MEMORY_ENTRY_PURGABLE_CONTROL, 4900);
    assert_eq!(vm_mig::MIG_MEMORY_ENTRY_ACCESS_TRACKING, 4901);
    assert_eq!(vm_mig::MIG_MEMORY_ENTRY_OWNERSHIP, 4902);
    assert_eq!(vm_mig::VM_FLAGS_RETURN_DATA_ADDR, 0x0010_0000);
    assert_eq!(vm_mig::VM_FLAGS_RETURN_4K_DATA_ADDR, 0x0080_0000);

    let reg = IoRegistry::new();
    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(14_700, 501, false);
    let (_host_p, self_p, reply_p) = setup_task_ports(&task);

    let mut alloc_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_p,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_ALLOCATE,
    }
    .encode(&mut alloc_req);
    alloc_req.extend_from_slice(&NDR_RECORD_X86_64);
    alloc_req.extend_from_slice(&0u64.to_le_bytes());
    alloc_req.extend_from_slice(&8192u64.to_le_bytes());
    alloc_req.extend_from_slice(&1u32.to_le_bytes());
    finalize_mach_msg_size(&mut alloc_req);
    let alloc_rep = srv.handle_request_packet(&task, &alloc_req);
    let src_va = u64::from_le_bytes(alloc_rep[36..44].try_into().unwrap());
    task.vm
        .lock()
        .write_user_bytes(src_va, b"WAVE14_SPLIT_PARITY")
        .unwrap();

    let mut me_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_p,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 4817,
    }
    .encode(&mut me_req);
    me_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: PortName::NULL,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut me_req);
    me_req.extend_from_slice(&NDR_RECORD_X86_64);
    me_req.extend_from_slice(&8192u64.to_le_bytes());
    me_req.extend_from_slice(&src_va.to_le_bytes());
    me_req.extend_from_slice(&3u32.to_le_bytes());
    finalize_mach_msg_size(&mut me_req);
    let me_rep = srv.handle_request_packet(&task, &me_req);
    let me_port = parse_single_port_complex_reply(&me_rep, 4917).unwrap();
    assert_ne!(me_port, PortName::NULL);

    for id in [4900, 4901, 4902] {
        let rep = srv.handle_request_packet(&task, &build_u32_mig_req(id, me_port, reply_p, 0));
        assert_eq!(MachMsgHeaderWire::decode(&rep).unwrap().msgh_id, id + 100);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
    }

    let mut map_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_p,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_MAP,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: me_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&NDR_RECORD_X86_64);
    map_req.extend_from_slice(&0u64.to_le_bytes());
    map_req.extend_from_slice(&8192u64.to_le_bytes());
    map_req.extend_from_slice(&0xFFFu64.to_le_bytes());
    map_req.extend_from_slice(&1u32.to_le_bytes());
    map_req.extend_from_slice(&0u64.to_le_bytes());
    map_req.extend_from_slice(&0u32.to_le_bytes());
    map_req.extend_from_slice(&3u32.to_le_bytes());
    map_req.extend_from_slice(&3u32.to_le_bytes());
    finalize_mach_msg_size(&mut map_req);
    let map_rep = srv.handle_request_packet(&task, &map_req);
    let mapped_va = u64::from_le_bytes(map_rep[36..44].try_into().unwrap());
    assert_eq!(
        task.vm.lock().read_user_bytes(mapped_va, 19).unwrap(),
        b"WAVE14_SPLIT_PARITY"
    );

    let mut reg_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_p,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REGION_RECURSE,
    }
    .encode(&mut reg_req);
    reg_req.extend_from_slice(&NDR_RECORD_X86_64);
    reg_req.extend_from_slice(&mapped_va.to_le_bytes());
    reg_req.extend_from_slice(&0u32.to_le_bytes());
    reg_req.extend_from_slice(&19u32.to_le_bytes());
    finalize_mach_msg_size(&mut reg_req);
    let reg_rep = srv.handle_request_packet(&task, &reg_req);
    assert_eq!(MachMsgHeaderWire::decode(&reg_rep).unwrap().msgh_id, 4915);

    let mut c_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_p,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 3231,
    }
    .encode(&mut c_req);
    c_req.extend_from_slice(&NDR_RECORD_X86_64);
    c_req.extend_from_slice(&0x10u32.to_le_bytes());
    c_req.extend_from_slice(&0u32.to_le_bytes());
    c_req.extend_from_slice(&0u64.to_le_bytes());
    c_req.extend_from_slice(&0u64.to_le_bytes());
    c_req.extend_from_slice(&0xCAFE_BABE_1414u64.to_le_bytes());
    finalize_mach_msg_size(&mut c_req);
    let c_rep = srv.handle_request_packet(&task, &c_req);
    let constructed = u32::from_le_bytes(c_rep[36..40].try_into().unwrap());
    assert_ne!(constructed, 0);

    let ctx_rep = srv.handle_request_packet(
        &task,
        &build_u32_mig_req(MIG_MACH_PORT_GET_CONTEXT, self_p, reply_p, constructed),
    );
    assert_eq!(
        u64::from_le_bytes(ctx_rep[36..44].try_into().unwrap()),
        0xCAFE_BABE_1414
    );

    let names_rep = srv.handle_request_packet(&task, &build_req_simple_no_args(3200, self_p, reply_p));
    let names_ool = MachOolDescriptor64Wire::decode(&names_rep[28..44]).unwrap();
    assert!(names_ool.size >= 16);

    let sinfo_rep = srv.handle_request_packet(&task, &build_req_simple_no_args(3235, self_p, reply_p));
    assert_eq!(MachMsgHeaderWire::decode(&sinfo_rep).unwrap().msgh_id, 3335);
}
