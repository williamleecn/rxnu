#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M248-M249`, `v49.0.0` GA) External Integration Tests (Part 1):
//! 1. `IoSurfaceMachPortKObject::on_no_senders` -> `UserClient::release_mach_port_token(token)`
//!    when all send rights to an `IOSurfaceCreateMachPort` (`sel=35/13`) port are destroyed.
//! 2. `sel == 34` (`IOSurfaceRootUserClient::lookupFromMachPort`) + `sel == 4` `IOSURFACE_TASK_VA_CACHE`
//!    VA lookup/reuse (`(pix_va, st_va, ts_va)`) without duplicate mappings across repeated lookups.
//! 3. `cleanup_iosurface_va_cache_for_pid(pid)` process-exit eviction while preserving `WindowServer`'s
//!    active mapped VAs across `sel == 1`.
//! 4. `IOPMrootDomain` / `RootDomainUserClient::client_close` dead notification port pruning across 9 GUI app launches.

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mig_iokit::{IokitMigServer, MIG_IOKIT_ITERATOR_NEXT, MIG_IOKIT_SERVICE_CLOSE};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2867_set_notification_port,
    build_req_2881_matching_bin, build_req_simple_no_args, parse_single_port_complex_reply,
};
use rxnu_osserialize::{OsValue, encode_binary};
use std::sync::Arc;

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
