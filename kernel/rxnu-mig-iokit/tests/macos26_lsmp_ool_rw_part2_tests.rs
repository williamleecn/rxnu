#![forbid(unsafe_code)]

//! Batch 2 Track 3 (Part 2) — macOS 26.7.3 `lsmp` & `Activity Monitor` Writable Private MIG OOL Tests
//! (`MIG 3211` `mach_port_get_set_status`, `MIG 204` `host_processor_info`, `MIG 3223`, and `MIG 3224`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;

fn build_mig_req_no_args(msgh_id: i32, remote_port: PortName, reply_port: PortName) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    finalize_mach_msg_size(&mut out);
    out
}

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

#[test]
fn test_mig_3211_get_set_status_and_mig_204_host_processor_info_ool_rw() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let caller = MachTaskContext::new(90, 0, false);
    srv.register_task(&caller);

    let self_task_port = caller
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: caller.pid,
            uid: caller.uid,
        }))
        .unwrap();
    let host_port = caller
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let reply_p = caller.ipc.lock().allocate_receive_port();

    // Create a port set with 3 member receive ports and query MIG 3211.
    let (pset, m1, m2, m3) = {
        let mut ipc = caller.ipc.lock();
        let ps = ipc.allocate_port_set();
        let p1 = ipc.allocate_receive_port();
        let p2 = ipc.allocate_receive_port();
        let p3 = ipc.allocate_receive_port();
        ipc.insert_pset_member(p1, ps).unwrap();
        ipc.insert_pset_member(p2, ps).unwrap();
        ipc.insert_pset_member(p3, ps).unwrap();
        (ps, p1, p2, p3)
    };

    let rep_3211 = srv.handle_request_packet(
        &caller,
        &build_mig_u32_req(3211, self_task_port, reply_p, &[pset.raw()]),
    );
    let hdr_3211 = MachMsgHeaderWire::decode(&rep_3211).unwrap();
    assert_eq!(hdr_3211.msgh_id, 3311);
    assert_ne!(hdr_3211.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    let members_ool = MachOolDescriptor64Wire::decode(&rep_3211[28..44]).unwrap();
    let members_cnt = u64::from_le_bytes(rep_3211[60..68].try_into().unwrap());
    assert_eq!(members_cnt, 3);
    assert_eq!(members_ool.size, 12);
    assert_eq!(
        caller
            .vm
            .lock()
            .query_vm_region(members_ool.address)
            .map(|(_, _, p)| p),
        Some(VmProt::RW)
    );

    let orig_members = caller
        .vm
        .lock()
        .read_user_bytes(members_ool.address, 12)
        .unwrap();
    let mut member_words: Vec<u32> = orig_members
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert!(member_words.contains(&m1.raw()));
    assert!(member_words.contains(&m2.raw()));
    assert!(member_words.contains(&m3.raw()));

    // Mutate member order and offset +0x6c in-place, read back, and unmap cleanly.
    member_words.reverse();
    let mut rev_bytes = Vec::with_capacity(12);
    for &w in &member_words {
        rev_bytes.extend_from_slice(&w.to_le_bytes());
    }
    caller
        .vm
        .lock()
        .write_user_bytes(members_ool.address, &rev_bytes)
        .unwrap();
    caller
        .vm
        .lock()
        .write_user_bytes(members_ool.address + 0x6c, &0xABCD_EF01u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        caller
            .vm
            .lock()
            .read_user_bytes(members_ool.address, 12)
            .unwrap(),
        rev_bytes
    );
    assert_eq!(
        u32::from_le_bytes(
            caller
                .vm
                .lock()
                .read_user_bytes(members_ool.address + 0x6c, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        0xABCD_EF01
    );
    caller
        .vm
        .lock()
        .unmap_range(members_ool.address, members_ool.size as usize)
        .unwrap();
    assert_eq!(
        caller.vm.lock().read_user_bytes(members_ool.address, 4),
        Err(KernReturn::InvalidAddress)
    );

    // Query MIG 204 (host_processor_info, PROCESSOR_CPU_LOAD_INFO = 2) and mutate OOL buffer at +0x6c.
    let rep_204 = srv.handle_request_packet(
        &caller,
        &build_mig_u32_req(204, host_port, reply_p, &[2]),
    );
    let hdr_204 = MachMsgHeaderWire::decode(&rep_204).unwrap();
    assert_eq!(hdr_204.msgh_id, 304);
    let cpu_ool = MachOolDescriptor64Wire::decode(&rep_204[28..44]).unwrap();
    assert!(cpu_ool.size >= 16);
    assert_eq!(
        caller
            .vm
            .lock()
            .query_vm_region(cpu_ool.address)
            .map(|(_, _, p)| p),
        Some(VmProt::RW)
    );
    caller
        .vm
        .lock()
        .write_user_bytes(cpu_ool.address, &0x7777_8888u32.to_le_bytes())
        .unwrap();
    caller
        .vm
        .lock()
        .write_user_bytes(cpu_ool.address + 0x6c, &0x9999_AAAAu32.to_le_bytes())
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(
            caller
                .vm
                .lock()
                .read_user_bytes(cpu_ool.address, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        0x7777_8888
    );
    assert_eq!(
        u32::from_le_bytes(
            caller
                .vm
                .lock()
                .read_user_bytes(cpu_ool.address + 0x6c, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        0x9999_AAAA
    );
    caller
        .vm
        .lock()
        .unmap_range(cpu_ool.address, cpu_ool.size as usize)
        .unwrap();
    assert_eq!(
        caller.vm.lock().read_user_bytes(cpu_ool.address, 4),
        Err(KernReturn::InvalidAddress)
    );
}

#[test]
fn test_mig_3223_mach_port_space_info_ool_rw_and_mig_3224_dnrequest_info() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let caller = MachTaskContext::new(100, 0, false);
    let target = MachTaskContext::new(39, 88, false);
    srv.register_task(&caller);
    srv.register_task(&target);

    let watched_port = target.ipc.lock().allocate_receive_port();
    let notify_port = IpcPort::new_message_queue();
    {
        let ipc = target.ipc.lock();
        let pobj = ipc.lookup_any_port(watched_port).unwrap();
        let _ = pobj.register_dead_name_watcher_for_task(target.pid, notify_port, watched_port);
    }

    let target_task_port = caller
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: target.pid,
            uid: target.uid,
        }))
        .unwrap();
    let reply_p = caller.ipc.lock().allocate_receive_port();

    // MIG 3223: mach_port_space_info
    let rep_3223 = srv.handle_request_packet(
        &caller,
        &build_mig_req_no_args(3223, target_task_port, reply_p),
    );
    let hdr_3223 = MachMsgHeaderWire::decode(&rep_3223).unwrap();
    assert_eq!(hdr_3223.msgh_id, 3323);
    assert_eq!(rep_3223.len(), 100);
    let table_ool = MachOolDescriptor64Wire::decode(&rep_3223[28..44]).unwrap();
    let tree_ool = MachOolDescriptor64Wire::decode(&rep_3223[44..60]).unwrap();
    let table_cnt = u32::from_le_bytes(rep_3223[92..96].try_into().unwrap());
    let tree_cnt = u32::from_le_bytes(rep_3223[96..100].try_into().unwrap());
    assert!(table_cnt >= 2);
    assert_eq!(table_ool.size, table_cnt * 28);
    assert_eq!(tree_ool.address, 0);
    assert_eq!(tree_ool.size, 0);
    assert_eq!(tree_cnt, 0);
    assert_eq!(
        caller
            .vm
            .lock()
            .query_vm_region(table_ool.address)
            .map(|(_, _, p)| p),
        Some(VmProt::RW)
    );

    caller
        .vm
        .lock()
        .write_user_bytes(table_ool.address + 0x6c, &0x4242_2673u32.to_le_bytes())
        .expect("MIG 3223 table_info OOL array must be writable at +0x6c");
    assert_eq!(
        u32::from_le_bytes(
            caller
                .vm
                .lock()
                .read_user_bytes(table_ool.address + 0x6c, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        0x4242_2673
    );
    caller
        .vm
        .lock()
        .unmap_range(table_ool.address, table_ool.size as usize)
        .unwrap();

    // MIG 3224: mach_port_dnrequest_info
    let rep_3224 = srv.handle_request_packet(
        &caller,
        &build_mig_u32_req(3224, target_task_port, reply_p, &[watched_port.raw()]),
    );
    let hdr_3224 = MachMsgHeaderWire::decode(&rep_3224).unwrap();
    assert_eq!(hdr_3224.msgh_id, 3324);
    assert_eq!(rep_3224.len(), 44);
    let ret_code = i32::from_le_bytes(rep_3224[32..36].try_into().unwrap());
    let dnr_total = u32::from_le_bytes(rep_3224[36..40].try_into().unwrap());
    let dnr_used = u32::from_le_bytes(rep_3224[40..44].try_into().unwrap());
    assert_eq!(ret_code, 0);
    assert!(dnr_total >= 1);
    assert_eq!(dnr_used, 1);
}
