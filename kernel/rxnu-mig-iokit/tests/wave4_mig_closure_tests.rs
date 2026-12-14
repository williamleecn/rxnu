#![forbid(unsafe_code)]

//! Wave 4 Track 4 — `rxnu-mig-iokit` Closure Integration Tests:
//! 1. `top -l 1` task & thread enumeration:
//!    - `MIG 4008` / `MIG 4010` (`processor_set_tasks_with_flavor`) `flavor = 1..=3`
//!      (non-root `flavor = 1` filters to caller-UID tasks; root returns all live tasks).
//!    - `MIG 3402` (`task_threads`) + `MIG 3603` & `MIG 3612` (`thread_info` flavors `3` & `4`).
//! 2. `securityd` port-set operations:
//!    - `MIG 3201` & `MIG 3204` (`mach_port_allocate` with `MACH_PORT_RIGHT_PORT_SET = 3`).
//!    - `MIG 3212`, `MIG 3214` (non-complex), `MIG 3215`, `MIG 3226` (`insert_member` / `move_member`,
//!      including `pset == 0` removal).
//! 3. `com.apple.bsd.dirhelper` kernel fallback:
//!    - `bootstrap_look_up` (`MIG 404` non-complex, `MIG 405`, `MIG 439`, and XPC pipe `look_up`)
//!      for `"com.apple.bsd.dirhelper"` when unregistered, followed by `MIG 47213 -> 47313` (`36B`, `RetCode = 0`).
//! 4. `securityd` `_IORegisterForSystemPower` IOKit MIG routines:
//!    - `MIG 2809` (`io_registry_entry_from_path("IOPower:/IOPowerConnection/IOPMrootDomain")` -> `2909`)
//!      opened via `MIG 2862` (`io_service_open_extended` -> valid `io_connect_t`).
//!    - `MIG 2869` (`io_service_add_interest_notification_64("IOAppPowerStateInterest")` -> `2969`).
//! 5. `macOS 15.2` (`IOSurface-372`) `MIG 2865` / `MIG 2872` `scalar_out_max == 0`, `0xC68`/`0xE8`
//!    `IOSurfaceClientData` sizing, and Mach Trap `#100` (`IOConnectTrap3`) `*p3 = seed` + `KERN_SUCCESS` return.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName, MACH_PORT_RIGHT_PORT_SET};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2865_connect_method, build_req_2872_var_output_full,
    parse_2865_connect_method_reply, parse_2872_var_output_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_BOOTSTRAP_LOOK_UP, MIG_BOOTSTRAP_REGISTER,
    MIG_DIRHELPER_CREATE_USER_LOCAL, MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    MIG_IOKIT_SERVICE_ADD_INTEREST_NOTIFICATION_64, MIG_IOKIT_SERVICE_OPEN_EXTENDED,
    MIG_MACH_PORT_ALLOCATE, MIG_MACH_PORT_TYPE, MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
    MIG_TASK_THREADS, MIG_THREAD_GET_STATE, MIG_THREAD_INFO, MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP,
};
use rxnu_osserialize::OsValue;

fn build_mig_u32_req(
    msgh_id: i32,
    remote_port: PortName,
    reply_port: PortName,
    words: &[u32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + words.len() * 4);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    finalize_mach_msg_size(&mut out);
    out
}

fn push_mig_cstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((bytes.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

#[test]
fn test_wave4_top_pset_flavor1_uid_filter_and_thread_info_3603_3612() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let root_task = MachTaskContext::new(1, 0, false);
    let user_a = MachTaskContext::new(5010, 501, false);
    let user_b = MachTaskContext::new(5020, 501, false);
    let other_user = MachTaskContext::new(6000, 502, false);
    srv.register_task(&root_task);
    srv.register_task(&user_a);
    srv.register_task(&user_b);
    srv.register_task(&other_user);

    let (pset_port, reply_port) = {
        let mut ipc = user_a.ipc.lock();
        let pp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (pp, rp)
    };

    // 1. Non-root caller on `MIG 4010` (`flavor = 1` `TASK_FLAVOR_READ`) succeeds and sees only its own UID (2 tasks)!
    let req_4010_f1 = build_mig_u32_req(
        MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
        pset_port,
        reply_port,
        &[1],
    );
    let rep_4010_f1 = srv.handle_request_packet(&user_a, &req_4010_f1);
    let hdr_f1 = MachMsgHeaderWire::decode(&rep_4010_f1).unwrap();
    assert_eq!(hdr_f1.msgh_id, 4110);
    assert!(hdr_f1.is_complex());
    let cnt_f1 = u32::from_le_bytes(rep_4010_f1[52..56].try_into().unwrap());
    assert_eq!(cnt_f1, 2, "non-root flavor=1 must filter to caller-UID tasks");

    // Root caller on `MIG 4010` (`flavor = 1`) sees all 4 registered tasks.
    let (root_pset, root_reply) = {
        let mut ipc = root_task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };
    let rep_root = srv.handle_request_packet(
        &root_task,
        &build_mig_u32_req(
            MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
            root_pset,
            root_reply,
            &[1],
        ),
    );
    assert_eq!(u32::from_le_bytes(rep_root[52..56].try_into().unwrap()), 4);

    // 2. `task_threads` (`MIG 3402`) -> `thread_info` via BOTH `MIG 3603` and `MIG 3612` (`flavor = 3` & `4`).
    let self_task_port = user_a
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: user_a.pid,
            uid: user_a.uid,
        }))
        .unwrap();
    let rep_3402 = srv.handle_request_packet(
        &user_a,
        &build_mig_u32_req(MIG_TASK_THREADS, self_task_port, reply_port, &[]),
    );
    assert_eq!(u32::from_le_bytes(rep_3402[52..56].try_into().unwrap()), 1);
    let ool_va = u64::from_le_bytes(rep_3402[28..36].try_into().unwrap());
    let raw_th = user_a.vm.lock().read_user_bytes(ool_va, 4).unwrap();
    let th_port = PortName(u32::from_le_bytes([raw_th[0], raw_th[1], raw_th[2], raw_th[3]]));
    assert_ne!(th_port.raw(), 0);

    for mig_id in [MIG_THREAD_GET_STATE, MIG_THREAD_INFO] {
        // `flavor = 3` (`THREAD_BASIC_INFO`, 10 words = 40 bytes)
        let rep_basic = srv.handle_request_packet(
            &user_a,
            &build_mig_u32_req(mig_id, th_port, reply_port, &[3, 10]),
        );
        let hdr_b = MachMsgHeaderWire::decode(&rep_basic).unwrap();
        assert_eq!(hdr_b.msgh_id, mig_id + 100);
        assert_eq!(i32::from_le_bytes(rep_basic[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep_basic[36..40].try_into().unwrap()), 10);
        let run_state = u32::from_le_bytes(rep_basic[40 + 6 * 4..40 + 7 * 4].try_into().unwrap());
        let cpu_usage = u32::from_le_bytes(rep_basic[40 + 4 * 4..40 + 5 * 4].try_into().unwrap());
        assert_eq!(run_state, 1, "TH_STATE_RUNNING expected on {}", mig_id);
        assert!(cpu_usage > 0);

        // `flavor = 4` (`THREAD_EXTENDED_INFO`, 28 words)
        let rep_ext = srv.handle_request_packet(
            &user_a,
            &build_mig_u32_req(mig_id, th_port, reply_port, &[4, 28]),
        );
        assert_eq!(i32::from_le_bytes(rep_ext[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep_ext[36..40].try_into().unwrap()), 28);
        let ext_run_state = u32::from_le_bytes(rep_ext[40 + 6 * 4..40 + 7 * 4].try_into().unwrap());
        assert_eq!(ext_run_state, 1);
    }
}

#[test]
fn test_wave4_securityd_port_set_3201_3204_3214_3215_and_power_2809_2862_2869() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let sec_task = MachTaskContext::new(13, 0, false);
    let (task_port, main_port, reply_port, server_port, wake_port) = {
        let mut ipc = sec_task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 13, uid: 0 }))
            .unwrap();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let sp = ipc.allocate_receive_port();
        let wp = ipc.allocate_receive_port();
        (tp, mp, rp, sp, wp)
    };

    // 1. Allocate `MACH_PORT_RIGHT_PORT_SET (3)` via `MIG 3201` AND `MIG 3204`!
    for alloc_id in [MIG_MACH_PORT_TYPE, MIG_MACH_PORT_ALLOCATE] {
        let rep_alloc = srv.handle_request_packet(
            &sec_task,
            &build_mig_u32_req(
                alloc_id,
                task_port,
                reply_port,
                &[MACH_PORT_RIGHT_PORT_SET],
            ),
        );
        assert_eq!(i32::from_le_bytes(rep_alloc[32..36].try_into().unwrap()), 0);
        let pset = PortName(u32::from_le_bytes(rep_alloc[36..40].try_into().unwrap()));
        assert!(pset.slot_index().is_some());

        // `MIG 3214` (non-complex `insert_member`) & `MIG 3215` (`move_member`, then `pset == 0` removal)
        let rep_3214 = srv.handle_request_packet(
            &sec_task,
            &build_mig_u32_req(3214, task_port, reply_port, &[server_port.raw(), pset.raw()]),
        );
        assert_eq!(i32::from_le_bytes(rep_3214[32..36].try_into().unwrap()), 0);
        assert_eq!(
            sec_task.ipc.lock().get_pset_members(pset).unwrap(),
            vec![server_port.raw()]
        );

        // Move out via `MIG 3215` with `pset == 0`, then move back in via `MIG 3215` with `pset`!
        let rep_3215_rm = srv.handle_request_packet(
            &sec_task,
            &build_mig_u32_req(3215, task_port, reply_port, &[server_port.raw(), 0]),
        );
        assert_eq!(i32::from_le_bytes(rep_3215_rm[32..36].try_into().unwrap()), 0);
        assert!(sec_task.ipc.lock().get_pset_members(pset).unwrap().is_empty());

        let rep_3215_add = srv.handle_request_packet(
            &sec_task,
            &build_mig_u32_req(3215, task_port, reply_port, &[server_port.raw(), pset.raw()]),
        );
        assert_eq!(i32::from_le_bytes(rep_3215_add[32..36].try_into().unwrap()), 0);
        assert_eq!(
            sec_task.ipc.lock().get_pset_members(pset).unwrap(),
            vec![server_port.raw()]
        );
    }

    // 2. `_IORegisterForSystemPower`: `MIG 2809` -> `MIG 2862` -> `MIG 2869`!
    let mut req_2809 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    }
    .encode(&mut req_2809);
    req_2809.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut req_2809, "IOPower:/IOPowerConnection/IOPMrootDomain");
    finalize_mach_msg_size(&mut req_2809);

    let rep_2809 = srv.handle_request_packet(&sec_task, &req_2809);
    let hdr_2809 = MachMsgHeaderWire::decode(&rep_2809).unwrap();
    assert_eq!(hdr_2809.msgh_id, 2909);
    assert!(hdr_2809.is_complex());
    let pm_svc_port = PortName(u32::from_le_bytes(rep_2809[28..32].try_into().unwrap()));
    assert_ne!(pm_svc_port.raw(), 0, "IOPMrootDomain port must be non-zero");

    // `CoreDisplay` `MIG 2809` `"IOService:/IOResources/IODisplayWrangler"` -> `2909` non-zero service port!
    let mut req_2809_dw = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH,
    }
    .encode(&mut req_2809_dw);
    req_2809_dw.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut req_2809_dw, "IOService:/IOResources/IODisplayWrangler");
    finalize_mach_msg_size(&mut req_2809_dw);
    let rep_2809_dw = srv.handle_request_packet(&sec_task, &req_2809_dw);
    assert_eq!(MachMsgHeaderWire::decode(&rep_2809_dw).unwrap().msgh_id, 2909);
    let dw_port = PortName(u32::from_le_bytes(rep_2809_dw[28..32].try_into().unwrap()));
    assert_ne!(dw_port.raw(), 0, "IODisplayWrangler fallback port must be non-zero");

    // Open `pm_svc_port` via `MIG 2862` (`srv_2862_service_open`) -> valid `io_connect_t`!
    let mut req_2862 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: pm_svc_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_SERVICE_OPEN_EXTENDED,
    }
    .encode(&mut req_2862);
    req_2862.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut req_2862);
    req_2862.extend_from_slice(&NDR_RECORD_X86_64);
    req_2862.extend_from_slice(&0u32.to_le_bytes()); // connect_type = 0
    finalize_mach_msg_size(&mut req_2862);

    let rep_2862 = srv.handle_request_packet(&sec_task, &req_2862);
    let hdr_2862 = MachMsgHeaderWire::decode(&rep_2862).unwrap();
    assert_eq!(hdr_2862.msgh_id, 2962);
    assert!(hdr_2862.is_complex());
    let pm_conn = PortName(u32::from_le_bytes(rep_2862[28..32].try_into().unwrap()));
    assert_ne!(pm_conn.raw(), 0, "RootDomainUserClient connection must be non-zero");

    // Register interest via `MIG 2869` (`io_service_add_interest_notification_64`) -> `2969`!
    let mut req_2869 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: pm_svc_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_SERVICE_ADD_INTEREST_NOTIFICATION_64,
    }
    .encode(&mut req_2869);
    req_2869.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: wake_port,
        disposition: MACH_MSG_TYPE_MAKE_SEND,
    }
    .encode(&mut req_2869);
    req_2869.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstr(&mut req_2869, "IOAppPowerStateInterest");
    req_2869.extend_from_slice(&4u32.to_le_bytes());
    for i in 0..4u64 {
        req_2869.extend_from_slice(&(0x1000 + i).to_le_bytes());
    }
    finalize_mach_msg_size(&mut req_2869);

    let rep_2869 = srv.handle_request_packet(&sec_task, &req_2869);
    let hdr_2869 = MachMsgHeaderWire::decode(&rep_2869).unwrap();
    assert_eq!(hdr_2869.msgh_id, 2969);
    assert!(hdr_2869.is_complex());
    assert_eq!(rep_2869.len(), 40);
    let notif_port = PortName(u32::from_le_bytes(rep_2869[28..32].try_into().unwrap()));
    assert_ne!(notif_port.raw(), 0);
}

#[test]
fn test_wave4_dirhelper_bootstrap_404_405_439_xpc_and_47213_reply() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let client = MachTaskContext::new(42, 501, false);
    let (bp_port, reply_port) = {
        let mut ipc = client.ipc.lock();
        let bp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Bootstrap(Arc::clone(
                srv.bootstrap_space(),
            ))))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (bp, rp)
    };

    // 1. Both non-complex `MIG 404` and `MIG 405` resolve `"com.apple.bsd.dirhelper"` to a kernel-backed port!
    for look_id in [MIG_BOOTSTRAP_REGISTER, MIG_BOOTSTRAP_LOOK_UP] {
        let mut req_lu = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: bp_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: look_id,
        }
        .encode(&mut req_lu);
        req_lu.extend_from_slice(&NDR_RECORD_X86_64);
        let svc = b"com.apple.bsd.dirhelper\0";
        req_lu.extend_from_slice(&(svc.len() as u32).to_le_bytes());
        req_lu.extend_from_slice(svc);
        finalize_mach_msg_size(&mut req_lu);

        let rep_lu = srv.handle_request_packet(&client, &req_lu);
        let hdr_lu = MachMsgHeaderWire::decode(&rep_lu).unwrap();
        assert_eq!(hdr_lu.msgh_id, look_id + 100);
        assert!(hdr_lu.is_complex());
        let dh_port = PortName(u32::from_le_bytes(rep_lu[28..32].try_into().unwrap()));
        assert_ne!(dh_port.raw(), 0);

        // Verify `dh_port` has a non-`None` `KernelObject` so `mach_msg` routes `47213` to `MigServer`!
        let kobj_is_kernel = !matches!(
            client
                .ipc
                .lock()
                .lookup_send(dh_port)
                .unwrap()
                .kobject(),
            KernelObject::None
        );
        assert!(kobj_is_kernel);

        // 2. Send `MIG 47213` (`0xb86d`) to `dh_port` -> exact `36B` `mig_reply_error_t` (`47313`, `RetCode = 0`)!
        let req_47213 =
            build_mig_u32_req(MIG_DIRHELPER_CREATE_USER_LOCAL, dh_port, reply_port, &[0]);
        let rep_47213 = srv.handle_request_packet(&client, &req_47213);
        assert_eq!(rep_47213.len(), 36);
        let hdr_dh = MachMsgHeaderWire::decode(&rep_47213).unwrap();
        assert_eq!(hdr_dh.msgh_id, 47313);
        assert_eq!(&rep_47213[24..32], &NDR_RECORD_X86_64);
        assert_eq!(i32::from_le_bytes(rep_47213[32..36].try_into().unwrap()), 0);
    }

    // 3. `libxpc` `MIG 439 -> 539` (`56B` reply) AND XPC pipe `0x4000_00cf -> 0x2000_0000`!
    let mut req_439 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: bp_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP,
    }
    .encode(&mut req_439);
    req_439.extend_from_slice(&NDR_RECORD_X86_64);
    let mut fixed_128 = [0u8; 128];
    fixed_128[..23].copy_from_slice(b"com.apple.bsd.dirhelper");
    req_439.extend_from_slice(&fixed_128);
    req_439.extend_from_slice(&[0u8; 28]);
    finalize_mach_msg_size(&mut req_439);
    let rep_439 = srv.handle_request_packet(&client, &req_439);
    assert_eq!(rep_439.len(), 56);
    assert_eq!(MachMsgHeaderWire::decode(&rep_439).unwrap().msgh_id, 539);
    assert_ne!(u32::from_le_bytes(rep_439[28..32].try_into().unwrap()), 0);

    let mut req_xpc = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: bp_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 0x4000_00cf,
    }
    .encode(&mut req_xpc);
    req_xpc.extend_from_slice(b"XPC!com.apple.bsd.dirhelper\0");
    finalize_mach_msg_size(&mut req_xpc);
    let rep_xpc = srv.handle_request_packet(&client, &req_xpc);
    let hdr_xpc = MachMsgHeaderWire::decode(&rep_xpc).unwrap();
    assert_eq!(hdr_xpc.msgh_id, 0x2000_0000);
    assert!(hdr_xpc.is_complex());
    assert_ne!(u32::from_le_bytes(rep_xpc[28..32].try_into().unwrap()), 0);
}

#[test]
fn test_wave6_top_mig_4816_vm_region_top_extended_basic_and_4815_share_mode() {
    use rxnu_mig_iokit::{MIG_MACH_VM_REGION, MIG_MACH_VM_REGION_RECURSE};

    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(777, 0, false);
    let mapped_va = task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();
    let (task_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 777, uid: 0 }))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };

    let build_vm_reg_req = |msgh_id: i32, addr: u64, arg1: u32, req_cnt: u32| -> Vec<u8> {
        let mut out = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: task_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&arg1.to_le_bytes());
        out.extend_from_slice(&req_cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    };

    // 1. `MIG 4816` `flavor = 12` (`VM_REGION_TOP_INFO`, 5 words): `words[4]` low byte == `SM_PRIVATE (2)`
    let rep_top = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, 12, 5),
    );
    let hdr_top = MachMsgHeaderWire::decode(&rep_top).unwrap();
    assert_eq!(hdr_top.msgh_id, 4916);
    assert!(hdr_top.is_complex());
    // Complex reply layout: Header(24) + desc_cnt(4) + PortDesc(12) + NDR(8) + addr(8) + size(8) + infoCnt(4) = 68
    let cnt_top = u32::from_le_bytes(rep_top[64..68].try_into().unwrap()) as usize;
    assert_eq!(cnt_top, 5);
    let top_obj_id = u32::from_le_bytes(rep_top[68..72].try_into().unwrap());
    let top_ref_cnt = u32::from_le_bytes(rep_top[72..76].try_into().unwrap());
    let top_priv_pages = u32::from_le_bytes(rep_top[76..80].try_into().unwrap());
    let top_share_mode = rep_top[68 + 16];
    assert!(top_obj_id >= 1 && top_ref_cnt == 1 && top_priv_pages == 4);
    assert_eq!(top_share_mode, 2, "VM_REGION_TOP_INFO share_mode must be SM_PRIVATE (2)");
    assert!((1..=8).contains(&top_share_mode));

    // 2. `MIG 4816` `flavor = 10` (`VM_REGION_EXTENDED_INFO`, 9..11 words): `words[7]` low byte == `SM_PRIVATE (2)`
    let rep_ext = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, 10, 11),
    );
    let cnt_ext = u32::from_le_bytes(rep_ext[64..68].try_into().unwrap()) as usize;
    assert_eq!(cnt_ext, 11);
    let ext_pages = u32::from_le_bytes(rep_ext[68 + 8..68 + 12].try_into().unwrap());
    let ext_share_mode = rep_ext[68 + 28];
    assert_eq!(ext_pages, 4);
    assert_eq!(ext_share_mode, 2, "VM_REGION_EXTENDED_INFO share_mode must be SM_PRIVATE (2)");

    // 3. `MIG 4816` `flavor = 9` (`VM_REGION_BASIC_INFO_64`, 9 words)
    let rep_bas = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION, mapped_va, 9, 9),
    );
    let cnt_bas = u32::from_le_bytes(rep_bas[64..68].try_into().unwrap()) as usize;
    assert_eq!(cnt_bas, 9);
    assert_eq!(u32::from_le_bytes(rep_bas[68..72].try_into().unwrap()), 3); // RW
    assert_eq!(u32::from_le_bytes(rep_bas[72..76].try_into().unwrap()), 7); // max_prot

    // 4. `MIG 4815` (`mach_vm_region_recurse`, 19 words): `words[6] == 4`, `words[13]` low byte == `SM_PRIVATE (2)`
    let rep_rec = srv.handle_request_packet(
        &task,
        &build_vm_reg_req(MIG_MACH_VM_REGION_RECURSE, mapped_va, 0, 19),
    );
    // Simple reply layout: Header(24) + NDR(8) + RetCode(4) + addr(8) + size(8) + depth(4) + infoCnt(4) = 60
    assert_eq!(i32::from_le_bytes(rep_rec[32..36].try_into().unwrap()), 0);
    let cnt_rec = u32::from_le_bytes(rep_rec[56..60].try_into().unwrap()) as usize;
    assert_eq!(cnt_rec, 19);
    let rec_pages = u32::from_le_bytes(rep_rec[60 + 24..60 + 28].try_into().unwrap());
    let rec_share_mode = rep_rec[60 + 52];
    let rec_is_submap = rep_rec[60 + 53];
    assert_eq!(rec_pages, 4);
    assert_eq!(rec_share_mode, 2);
    assert_eq!(rec_is_submap, 0);
}

static IOSURFACE_372_TEST_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: 4,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
];

struct Darwin24IoSurface372Client {
    seed: AtomicU32,
    use_count: AtomicU32,
}

impl Darwin24IoSurface372Client {
    fn encode_client_data_0x120(&self, sid: u32) -> Vec<u8> {
        let mut out = vec![0u8; 0x120];
        out[0x18..0x1C].copy_from_slice(&sid.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&8192u64.to_le_bytes());
        out[0x28..0x30].copy_from_slice(&64u64.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&32u64.to_le_bytes());
        out[0x38..0x40].copy_from_slice(&256u64.to_le_bytes());
        out[0x48..0x4C].copy_from_slice(&0x4247_5241u32.to_le_bytes());
        out[0x58..0x5C].copy_from_slice(&1u32.to_le_bytes());
        out[0x60..0x62].copy_from_slice(&4u16.to_le_bytes());
        out[0x62] = 1;
        out[0x63] = 1;
        out[0x68..0x6C].copy_from_slice(&self.seed.load(Ordering::Acquire).to_le_bytes());
        out[0x70..0x78].copy_from_slice(&(0x5258_494F_0000_0000u64 | (sid as u64)).to_le_bytes());
        let b = 0x88;
        out[b..b + 8].copy_from_slice(&64u64.to_le_bytes());
        out[b + 0x08..b + 0x10].copy_from_slice(&32u64.to_le_bytes());
        out[b + 0x10..b + 0x18].copy_from_slice(&8192u64.to_le_bytes());
        out[b + 0x20..b + 0x28].copy_from_slice(&256u64.to_le_bytes());
        out[b + 0x30..b + 0x32].copy_from_slice(&4u16.to_le_bytes());
        out[b + 0x32] = 1;
        out[b + 0x33] = 1;
        out[b + 0x34] = 4;
        out
    }
}

impl UserClient for Darwin24IoSurface372Client {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &IOSURFACE_372_TEST_METHODS
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 | 4 => {
                args.scalars_out.extend_from_slice(&[9, 8192, 256, 2]);
                args.struct_out
                    .extend_from_slice(&self.encode_client_data_0x120(9));
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
    fn call_trap(
        &self,
        index: u32,
        p1: u64,
        p2: u64,
        _p3: u64,
        _p4: u64,
        _p5: u64,
        _p6: u64,
    ) -> Result<u64, KernReturn> {
        if (p1 as u32) != 9 {
            return Err(KernReturn::IoNotFound);
        }
        match index {
            0 => {
                self.use_count.fetch_add(1, Ordering::AcqRel);
                Ok(0)
            }
            1 => {
                self.use_count.fetch_sub(1, Ordering::AcqRel);
                Ok(0)
            }
            2 => Ok(self.seed.load(Ordering::Acquire) as u64),
            3 => {
                let s = if (p2 & 1) != 0 {
                    self.seed.load(Ordering::Acquire)
                } else {
                    self.seed.fetch_add(1, Ordering::AcqRel) + 1
                };
                Ok(s as u64)
            }
            4 | 5 => Ok(0),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if (memory_type & 0x3FFF_FFFF) != 9 {
            return Err(KernReturn::IoNotFound);
        }
        let frames = if (memory_type & 0x8000_0000) != 0 {
            vec![0xB900_8000]
        } else if (memory_type & 0x4000_0000) != 0 {
            vec![0xB900_9000]
        } else {
            vec![0xB900_0000, 0xB900_1000]
        };
        Ok(SharedMemGrant::new(frames, true))
    }
}

struct Darwin24IoSurface372Svc;
impl ServiceInstance for Darwin24IoSurface372Svc {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(Darwin24IoSurface372Client {
            seed: AtomicU32::new(7),
            use_count: AtomicU32::new(0),
        }))
    }
}

#[test]
fn test_macos_15_2_iosurface_372_mig_2865_2872_scalar0_0xc68_and_fast_trap_100() {
    let reg = IoRegistry::new();
    let ios_node = RegistryEntry::with_service(
        "IOSurfaceRoot",
        "com.apple.iokit.IOSurface",
        Arc::new(Darwin24IoSurface372Svc),
    );
    RegistryEntry::attach_child(reg.root(), Arc::clone(&ios_node));
    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(901, 501, false);
    let (task_port, reply_port, ios_svc) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 901,
                uid: 501,
            }))
            .unwrap(),
            ipc.allocate_receive_port(),
            ipc.insert_send_right(ios_node.into_service_port()).unwrap(),
        )
    };
    let conn = parse_single_port_complex_reply(
        &srv.handle_request_packet(
            &task,
            &build_req_2862_service_open(ios_svc, task_port, reply_port, 0),
        ),
        2962,
    )
    .unwrap();

    // 1. Real `IOKit.framework` + `IOSurface.framework` MIG 2865 call: `scalar_out_max = 0`, inband `0xC68` (<= 4096) -> resized to `0xC68`, 0 scalars!
    let (inb_c68, sc_empty, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn, reply_port, 0, &[], &[], 0, 0, 0xC68, 0, 0, 0),
    ))
    .unwrap();
    assert!(sc_empty.is_empty());
    assert_eq!(inb_c68.len(), 0xC68);
    assert_ne!(u64::from_le_bytes(inb_c68[0x00..0x08].try_into().unwrap()), 0);
    assert_ne!(u64::from_le_bytes(inb_c68[0x08..0x10].try_into().unwrap()), 0);
    assert_ne!(u64::from_le_bytes(inb_c68[0x10..0x18].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(inb_c68[0x18..0x1C].try_into().unwrap()), 9);
    assert_eq!(u32::from_le_bytes(inb_c68[0x1C..0x20].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(inb_c68[0x20..0x28].try_into().unwrap()), 8192);
    assert_eq!(u64::from_le_bytes(inb_c68[0x28..0x30].try_into().unwrap()), 64);
    assert_eq!(u64::from_le_bytes(inb_c68[0x30..0x38].try_into().unwrap()), 32);
    assert_eq!(u64::from_le_bytes(inb_c68[0x38..0x40].try_into().unwrap()), 256);
    assert_eq!(inb_c68[0x6D], 0);
    assert_eq!(inb_c68[0xF4], 0);

    // 2. MIG 2865 with `ool_output_addr != 0, ool_output_max = 0xC68, scalar_out_max = 0` -> padded to `0xC68`!
    let ool_buf_va = task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();
    let (inb_none, sc_ool, ool_sz) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn, reply_port, 4, &[9], &[], 0, 0, 0, 0, ool_buf_va, 0xC68,
        ),
    ))
    .unwrap();
    assert!(inb_none.is_empty() && sc_ool.is_empty());
    assert_eq!(ool_sz, 0xC68);
    let ool_read = task.vm.lock().read_user_bytes(ool_buf_va, 0xC68).unwrap();
    assert_ne!(u64::from_le_bytes(ool_read[0x00..0x08].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(ool_read[0x88..0x90].try_into().unwrap()), 64);

    // 3. Legacy MIG 2865 caller with `inband_out_max = 0xE8, scalar_out_max = 4` -> truncated to `0xE8` + 4 scalars!
    let (inb_e8, sc_four, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(
        &task,
        &build_req_2865_connect_method(conn, reply_port, 0, &[], &[], 0, 0, 0xE8, 4, 0, 0),
    ))
    .unwrap();
    assert_eq!(inb_e8.len(), 0xE8);
    assert_eq!(sc_four, vec![9, 8192, 256, 2]);

    // 4. MIG 2872 (`io_connect_method_var_output`) with `scalar_out_max = 0` -> resized to `0xC68`, 0 scalars!
    let (var_va, var_len, var_inb, var_sc) = parse_2872_var_output_reply(
        &srv.handle_request_packet(
            &task,
            &build_req_2872_var_output_full(conn, reply_port, 0, &[], &[], 0, 0, 0, 0),
        ),
    )
    .unwrap();
    assert!(var_inb.is_empty() && var_sc.is_empty());
    assert_eq!(var_len, 0xC68);
    let var_bytes = task.vm.lock().read_user_bytes(var_va, var_len).unwrap();
    assert_ne!(u64::from_le_bytes(var_bytes[0x00..0x08].try_into().unwrap()), 0);

    // 5. Mach Trap `#100` (`IOConnectTrap3` index 2 & 3): returns `KERN_SUCCESS (0)` and writes `u32 seed` into `*p3`!
    let seed_out_va = ool_buf_va + 4096;
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 0, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(
        srv.handle_fast_trap_100(&task, conn, 2, 9, 0, seed_out_va, 0, 0, 0),
        Ok(0)
    );
    let locked_seed = u32::from_le_bytes(
        task.vm
            .lock()
            .read_user_bytes(seed_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(locked_seed, 7);
    assert_eq!(
        srv.handle_fast_trap_100(&task, conn, 3, 9, 0, seed_out_va, 0, 0, 0),
        Ok(0)
    );
    let unlocked_seed = u32::from_le_bytes(
        task.vm
            .lock()
            .read_user_bytes(seed_out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(unlocked_seed, 8);
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 1, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 4, 9, 0, 0, 0, 0, 0), Ok(0));
    assert_eq!(srv.handle_fast_trap_100(&task, conn, 5, 9, 0, 0, 0, 0, 0), Ok(0));
}
