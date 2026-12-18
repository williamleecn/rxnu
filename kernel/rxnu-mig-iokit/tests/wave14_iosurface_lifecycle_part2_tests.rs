#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M248-M249`, `v49.0.0` GA) External Integration Tests (Part 2):
//! `vm_mig` (`vm_memory_entry_mig` `pub use` re-export) & `launchd_mach_mig` (`mach_port_space_mig`) split parity.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::client_wire::{build_req_simple_no_args, parse_single_port_complex_reply};
use rxnu_mig_iokit::{
    vm_memory_entry_mig, vm_mig, IokitMigServer, MIG_MACH_PORT_GET_CONTEXT, MIG_MACH_VM_ALLOCATE,
    MIG_MACH_VM_MAP, MIG_MACH_VM_REGION_RECURSE,
};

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
