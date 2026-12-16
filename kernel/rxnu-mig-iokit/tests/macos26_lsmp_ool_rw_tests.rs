#![forbid(unsafe_code)]

//! Batch 2 Track 3 — macOS 26.7.3 `lsmp` & `Activity Monitor` Writable Private MIG OOL Mapping Tests
//! (`TaskVmSpace::map_ool_copy_rw`, `MIG 3200` `mach_port_names`, `MIG 3211` `mach_port_get_set_status`,
//! `MIG 204` `host_processor_info`, `MIG 3223` `mach_port_space_info`, and `MIG 3224` `mach_port_dnrequest_info`).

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
fn test_map_ool_readonly_preserved_and_map_ool_copy_rw_mutates_and_unmaps() {
    let task = MachTaskContext::new(81, 0, false);
    let mut init = vec![0u8; 0x80];
    for (idx, chunk) in init.chunks_exact_mut(4).enumerate() {
        chunk.copy_from_slice(&((0x1000 + idx as u32) * 3).to_le_bytes());
    }

    let ro_va = task
        .vm
        .lock()
        .map_ool_readonly(Arc::new(init.clone()))
        .expect("map_ool_readonly should succeed");
    assert_eq!(
        task.vm.lock().query_vm_region(ro_va).map(|(_, _, p)| p),
        Some(VmProt::RO)
    );
    assert_eq!(
        task.vm
            .lock()
            .write_user_bytes(ro_va + 0x6c, &0xDEAD_BEEFu32.to_le_bytes()),
        Err(KernReturn::ProtectionFailure),
        "map_ool_readonly must remain read-only for backward compatibility"
    );

    let rw_va = task
        .vm
        .lock()
        .map_ool_copy_rw(Arc::new(init.clone()))
        .expect("map_ool_copy_rw should succeed");
    assert_eq!(
        task.vm.lock().query_vm_region(rw_va).map(|(_, _, p)| p),
        Some(VmProt::RW)
    );

    // Mutate at +0x6c (the exact lsmp vec=14 err=0x7 write offset) and verify acquire_ool_input sees mutation.
    task.vm
        .lock()
        .write_user_bytes(rw_va + 0x6c, &0xCAFE_BABEu32.to_le_bytes())
        .expect("in-place write at +0x6c must succeed on map_ool_copy_rw");
    let read_back = task
        .vm
        .lock()
        .read_user_bytes(rw_va + 0x6c, 4)
        .expect("read_user_bytes at +0x6c");
    assert_eq!(u32::from_le_bytes(read_back.try_into().unwrap()), 0xCAFE_BABE);

    let acquired = task
        .vm
        .lock()
        .acquire_ool_input(rw_va, init.len())
        .expect("acquire_ool_input on mutated RW OOL buffer");
    assert_eq!(
        u32::from_le_bytes(acquired[0x6c..0x70].try_into().unwrap()),
        0xCAFE_BABE,
        "acquire_ool_input must observe user mutations rather than stale pre-copy data"
    );

    task.vm
        .lock()
        .unmap_range(rw_va, init.len())
        .expect("unmap_range / vm_deallocate must cleanly release RW OOL mapping");
    assert_eq!(
        task.vm.lock().read_user_bytes(rw_va, 4),
        Err(KernReturn::InvalidAddress)
    );
}

#[test]
fn test_mig_3200_mach_port_names_ool_rw_sort_at_0x6c_and_unmap() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let caller = MachTaskContext::new(81, 0, false); // lsmp caller
    let target = MachTaskContext::new(39, 88, false); // WindowServer target

    // Populate 27 ports in target so cnt == 0x1b and cnt * 4 == 0x6c (exact live WindowServer lsmp case).
    for _ in 0..27 {
        let _ = target.ipc.lock().allocate_receive_port();
    }
    let target_task_port = caller
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: target.pid,
            uid: target.uid,
        }))
        .unwrap();
    srv.register_task(&caller);
    srv.register_task(&target);
    let reply_p = caller.ipc.lock().allocate_receive_port();

    let rep = srv.handle_request_packet(
        &caller,
        &build_mig_req_no_args(3200, target_task_port, reply_p),
    );
    let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
    assert_eq!(hdr.msgh_id, 3300);
    assert_ne!(hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    assert_eq!(u32::from_le_bytes(rep[24..28].try_into().unwrap()), 2);

    let names_ool = MachOolDescriptor64Wire::decode(&rep[28..44]).unwrap();
    let types_ool = MachOolDescriptor64Wire::decode(&rep[44..60]).unwrap();
    let names_cnt = u32::from_le_bytes(rep[68..72].try_into().unwrap());
    let types_cnt = u32::from_le_bytes(rep[72..76].try_into().unwrap());
    assert_eq!(names_cnt, 27);
    assert_eq!(types_cnt, 27);
    assert_eq!(names_ool.size, 0x6c);
    assert_eq!(types_ool.size, 0x6c);
    assert_ne!(names_ool.address, 0);
    assert_ne!(types_ool.address, 0);

    // Verify both OOL buffers are mapped VmProt::RW in caller's VM space.
    assert_eq!(
        caller
            .vm
            .lock()
            .query_vm_region(names_ool.address)
            .map(|(_, _, p)| p),
        Some(VmProt::RW)
    );
    assert_eq!(
        caller
            .vm
            .lock()
            .query_vm_region(types_ool.address)
            .map(|(_, _, p)| p),
        Some(VmProt::RW)
    );

    // Sort names in descending order in-place and write sentinel scratch word at +0x6c on both pages.
    let raw_names = caller
        .vm
        .lock()
        .read_user_bytes(names_ool.address, names_ool.size as usize)
        .unwrap();
    let mut parsed_names: Vec<u32> = raw_names
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    parsed_names.sort_unstable_by(|a, b| b.cmp(a));
    let mut sorted_bytes = Vec::with_capacity(parsed_names.len() * 4);
    for &w in &parsed_names {
        sorted_bytes.extend_from_slice(&w.to_le_bytes());
    }
    caller
        .vm
        .lock()
        .write_user_bytes(names_ool.address, &sorted_bytes)
        .expect("in-place sort of MIG 3200 names array must succeed");
    caller
        .vm
        .lock()
        .write_user_bytes(names_ool.address + 0x6c, &0x1122_3344u32.to_le_bytes())
        .expect("write at names_va + 0x6c within page must succeed");
    caller
        .vm
        .lock()
        .write_user_bytes(types_ool.address + 0x6c, &0x5566_7788u32.to_le_bytes())
        .expect("write at types_va + 0x6c within page must succeed");

    let verify_names = caller
        .vm
        .lock()
        .read_user_bytes(names_ool.address, names_ool.size as usize)
        .unwrap();
    assert_eq!(verify_names, sorted_bytes);
    let scratch_t = caller
        .vm
        .lock()
        .read_user_bytes(types_ool.address + 0x6c, 4)
        .unwrap();
    assert_eq!(u32::from_le_bytes(scratch_t.try_into().unwrap()), 0x5566_7788);

    // Deallocate both OOL arrays via unmap_range (vm_deallocate).
    caller
        .vm
        .lock()
        .unmap_range(names_ool.address, names_ool.size as usize)
        .unwrap();
    caller
        .vm
        .lock()
        .unmap_range(types_ool.address, types_ool.size as usize)
        .unwrap();
    assert_eq!(
        caller.vm.lock().read_user_bytes(names_ool.address, 4),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        caller.vm.lock().read_user_bytes(types_ool.address, 4),
        Err(KernReturn::InvalidAddress)
    );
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
