#![forbid(unsafe_code)]
//! Stage M34 (`v5.4.0`) Integration Tests (`tests/` only):
//! 1. Cross-Task `ipc_kmsg` Port Right (`MAKE_SEND_ONCE`, `MAKE_SEND`, `MOVE_RECEIVE`) & OOL Memory
//!    (`MACH_MSG_OOL_DESCRIPTOR`, `MACH_MSG_OOL_PORTS_DESCRIPTOR`) Translation + Sender `AuditToken` Trailer.
//! 2. `IpcSpace::teardown_all_rights` firing immediate `MACH_NOTIFY_DEAD_NAME` (`72`) & `MACH_NOTIFY_NO_SENDERS` (`70`).
//! 3. `PID 1 /sbin/launchd` `TASK_BOOTSTRAP_PORT` `MIG 3409/3410` lifecycle & `posix_spawn` `PSPA_SPECIAL` inheritance.
//! 4. `/sbin/launchd` BSD syscall surface (`coalition`, `persona`, `pid_rusage`, `fileport`, `csrctl`, `kern.osvariant_status`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::posix_spawn_abi::{
    DecodedPosixSpawnDesc, PosixSpawnPortAction, apply_posix_spawn_desc_to_child,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{MACH_NOTIFY_DEAD_NAME, MACH_NOTIFY_NO_SENDERS, PortName, TASK_BOOTSTRAP_PORT};
use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_to_task};
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_VIRTUAL_COPY,
    MachMsgHeaderWire, MachOolDescriptor64Wire, MachPortDescriptorWire, NDR_RECORD_X86_64,
    finalize_mach_msg_size, mach_msgh_bits,
};
use rxnu_mig_iokit::{IokitMigServer, MIG_TASK_GET_SPECIAL_PORT, MIG_TASK_SET_SPECIAL_PORT};

#[test]
fn test_m34_cross_task_ipc_kmsg_port_rights_ool_memory_and_audit_trailer() {
    let server_task = MachTaskContext::new(1, 0, false);
    let client_task = MachTaskContext::new(42, 501, false);

    // Server (`PID 1`) creates bootstrap receive port, grants a send right to Client (`PID 42`)
    let srv_recv_name = server_task.ipc.lock().allocate_receive_port();
    let shared_port = server_task
        .ipc
        .lock()
        .lookup_receive_only(srv_recv_name)
        .unwrap();
    let cli_dest_name = client_task
        .ipc
        .lock()
        .insert_send_right(shared_port)
        .unwrap();

    // Client allocates a reply port (`MAKE_SEND_ONCE`), a service port (`MOVE_RECEIVE`),
    // and an OOL XPC payload buffer in Client's `TaskVmSpace`!
    let cli_reply_name = client_task.ipc.lock().allocate_receive_port();
    let cli_transferred_recv = client_task.ipc.lock().allocate_receive_port();
    let ool_payload = b"XPC_LAUNCHD_CHECKIN_PAYLOAD_V6";
    let cli_ool_va = client_task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0xFFF, VmProt::RW)
        .unwrap();
    client_task
        .vm
        .lock()
        .write_user_bytes(cli_ool_va, ool_payload)
        .unwrap();

    // Assemble complex Mach message in Client's namespace
    let mut pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: cli_dest_name,
        msgh_local_port: cli_reply_name,
        msgh_voucher_port: 0,
        msgh_id: 0x4000_0001,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&2u32.to_le_bytes()); // 2 descriptors: 1 MOVE_RECEIVE port + 1 OOL buffer
    MachPortDescriptorWire {
        name: cli_transferred_recv,
        disposition: MACH_MSG_TYPE_MOVE_RECEIVE,
    }
    .encode(&mut pkt);
    MachOolDescriptor64Wire {
        address: cli_ool_va,
        deallocate: true,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: ool_payload.len() as u32,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(b"INLINE_TAIL!");
    finalize_mach_msg_size(&mut pkt);

    // Copy-in from Client (`PID 42`, `uid 501`) and enqueue onto `shared_port`!
    let (dest_port, qmsg) =
        copyin_mach_message_from_task(&client_task, &pkt).expect("ipc_kmsg_copyin");
    // Verify `MOVE_RECEIVE` removed receive right from Client AND `deallocate: true` unmapped `cli_ool_va`!
    assert!(client_task
        .ipc
        .lock()
        .lookup_receive_only(cli_transferred_recv)
        .is_err());
    assert!(client_task
        .vm
        .lock()
        .read_user_bytes(cli_ool_va, 4)
        .is_err());
    dest_port.enqueue_kmsg(qmsg).unwrap();

    // Copy-out into Server (`PID 1`, `uid 0`)!
    let (popped_q, member_pn, pctx) = server_task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(srv_recv_name)
        .unwrap()
        .expect("dequeue kmsg");
    let srv_wire =
        copyout_mach_message_to_task(&server_task, popped_q, member_pn, pctx, 512, true)
            .expect("ipc_kmsg_copyout");

    let rx_hdr = MachMsgHeaderWire::decode(&srv_wire).unwrap();
    assert_ne!(rx_hdr.msgh_remote_port, PortName::NULL);
    // `msgh_remote_port` in Server is a brand-new SEND_ONCE right pointing back to Client's `cli_reply_name`!
    let srv_moved_recv = PortName(u32::from_le_bytes(srv_wire[28..32].try_into().unwrap()));
    assert!(server_task
        .ipc
        .lock()
        .lookup_receive_only(srv_moved_recv)
        .is_ok());

    let srv_ool_va = u64::from_le_bytes(srv_wire[40..48].try_into().unwrap());
    let srv_ool_sz = u32::from_le_bytes(srv_wire[52..56].try_into().unwrap()) as usize;
    assert_eq!(srv_ool_sz, ool_payload.len());
    let srv_read_ool = server_task
        .vm
        .lock()
        .read_user_bytes(srv_ool_va, srv_ool_sz)
        .unwrap();
    assert_eq!(srv_read_ool.as_slice(), ool_payload);

    // Verify 68-byte audit trailer carries Client's (`PID 42`, `uid 501`) authentic `audit_token_t`!
    let msg_sz = rx_hdr.msgh_size as usize;
    let trailer = &srv_wire[msg_sz..];
    assert_eq!(trailer.len(), 68);
    let sender_euid = u32::from_le_bytes(trailer[24..28].try_into().unwrap());
    let sender_pid = u32::from_le_bytes(trailer[40..44].try_into().unwrap());
    assert_eq!(sender_euid, 501);
    assert_eq!(sender_pid, 42);
}

#[test]
fn test_m34_teardown_on_exit_fires_dead_name_and_no_senders_and_bootstrap_mig() {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(false);

    // 1. PID 1 (`/sbin/launchd`) starts in native `single_user_null_bootstrap` mode:
    //    `task_get_special_port(TASK_BOOTSTRAP_PORT)` initially returns `MACH_PORT_NULL`!
    let launchd = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    launchd.task.set_single_user_null_bootstrap(true);
    let reply_p = launchd.task.ipc.lock().allocate_receive_port();

    let mut get_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: launchd.task_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: MIG_TASK_GET_SPECIAL_PORT,
    }
    .encode(&mut get_req);
    get_req.extend_from_slice(&NDR_RECORD_X86_64);
    get_req.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
    finalize_mach_msg_size(&mut get_req);

    let init_rep = mig.handle_request_packet(&launchd.task, &get_req);
    let init_bp = u32::from_le_bytes(init_rep[28..32].try_into().unwrap());
    assert_eq!(init_bp, 0, "PID 1 initial TASK_BOOTSTRAP_PORT must be NULL");

    // 2. PID 1 creates its root bootstrap port and calls `MIG 3410 task_set_special_port(TASK_BOOTSTRAP_PORT, bp)`!
    let root_bp = launchd.task.ipc.lock().allocate_receive_port();
    let _ = launchd.task.ipc.lock().make_send_from_receive(root_bp);
    let mut set_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: launchd.task_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: MIG_TASK_SET_SPECIAL_PORT,
    }
    .encode(&mut set_req);
    set_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: root_bp,
        disposition: MACH_MSG_TYPE_MAKE_SEND,
    }
    .encode(&mut set_req);
    set_req.extend_from_slice(&NDR_RECORD_X86_64);
    set_req.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
    finalize_mach_msg_size(&mut set_req);
    let _ = mig.handle_request_packet(&launchd.task, &set_req);

    // 3. PID 1 spawns a daemon child (`PID 2`) via `posix_spawn` `PSPA_SPECIAL` (`TASK_BOOTSTRAP_PORT`)!
    let child = BsdProcess::spawn_new_with_ppid(2, 1, 0, Arc::clone(&vfs), false);
    child.task.set_single_user_null_bootstrap(true);
    let desc = DecodedPosixSpawnDesc {
        port_actions: alloc::vec![PosixSpawnPortAction::SpecialPort {
            which: TASK_BOOTSTRAP_PORT,
            new_port: root_bp,
        }],
        ..Default::default()
    };
    apply_posix_spawn_desc_to_child(&launchd, &child, &desc).unwrap();

    // Child (`PID 2`) queries `MIG 3409 task_get_special_port(TASK_BOOTSTRAP_PORT)` -> receives valid non-NULL send right!
    let child_reply = child.task.ipc.lock().allocate_receive_port();
    let mut c_get = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: child.task_self_port,
        msgh_local_port: child_reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_TASK_GET_SPECIAL_PORT,
    }
    .encode(&mut c_get);
    c_get.extend_from_slice(&NDR_RECORD_X86_64);
    c_get.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
    finalize_mach_msg_size(&mut c_get);
    let c_rep = mig.handle_request_packet(&child.task, &c_get);
    let child_bp = PortName(u32::from_le_bytes(c_rep[28..32].try_into().unwrap()));
    assert_ne!(child_bp, PortName::NULL);

    // 4. Child creates a daemon port, hands send right to `launchd`, `launchd` watches `DEAD_NAME` on it,
    //    and `launchd` watches `NO_SENDERS` on a session port held only by Child!
    let notify_q = launchd.task.ipc.lock().allocate_receive_port();
    let session_port = launchd.task.ipc.lock().allocate_receive_port();
    let session_arc = launchd.task.ipc.lock().lookup_receive_only(session_port).unwrap();
    let _child_session_send = child.task.ipc.lock().insert_send_right(session_arc).unwrap();
    let _ = launchd
        .task
        .ipc
        .lock()
        .request_port_notification(session_port, MACH_NOTIFY_NO_SENDERS, 1, notify_q)
        .unwrap();

    let daemon_recv = child.task.ipc.lock().allocate_receive_port();
    let daemon_arc = child.task.ipc.lock().lookup_receive_only(daemon_recv).unwrap();
    let launchd_daemon_send = launchd.task.ipc.lock().insert_send_right(daemon_arc).unwrap();
    let _ = launchd
        .task
        .ipc
        .lock()
        .request_port_notification(launchd_daemon_send, MACH_NOTIFY_DEAD_NAME, 0, notify_q)
        .unwrap();

    // Simulate Child (`PID 2`) exit -> `teardown_all_rights()` MUST immediately fire BOTH `NO_SENDERS` & `DEAD_NAME`!
    child.task.ipc.lock().teardown_all_rights();
    let n1 = launchd
        .task
        .ipc
        .lock()
        .try_recv_message(notify_q)
        .unwrap()
        .expect("notification #1");
    let n2 = launchd
        .task
        .ipc
        .lock()
        .try_recv_message(notify_q)
        .unwrap()
        .expect("notification #2");
    let ids = [n1.msgh_id, n2.msgh_id];
    assert!(ids.contains(&MACH_NOTIFY_NO_SENDERS));
    assert!(ids.contains(&MACH_NOTIFY_DEAD_NAME));
}
