#![forbid(unsafe_code)]

//! Phase LV (`M273`, `v54.0.0`) — Darwin 25 `_dyld_process_info_create` Parity:
//! `MIG 3405` (`TASK_DYLD_INFO = 17`) Self & Cross-Task Introspection, `MIG 3444` Registration,
//! and `MIG 4821` (`_mach_vm_remap_new`) Unaligned Copy, Unmapped-Boundary `KERN_INVALID_ADDRESS`
//! Propagation (`withRemoteCString` Page-Clamp Retry), and Dead-Task `src_task` Rejection Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::*;

const TASK_DYLD_INFO_FLAVOR: u32 = 17;
const TASK_DYLD_INFO_COUNT: u32 = 5;
const DYLD_ALL_IMAGE_INFOS_64: u32 = 1;
const DARWIN25_ALL_IMAGE_INFOS_SIZE: usize = 0x170;
const MIG_MACH_VM_REMAP_NEW: i32 = 4821;

fn build_simple_req(msgh_id: i32, remote: PortName, reply: PortName, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload);
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_remap_new_req(
    target_port: PortName,
    reply_port: PortName,
    src_task_port: PortName,
    target_addr: u64,
    size: u64,
    mask: u64,
    flags: i32,
    src_addr: u64,
    copy: bool,
    cur_prot: i32,
    max_prot: i32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REMAP_NEW,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: src_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&target_addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&(flags as u32).to_le_bytes());
    out.extend_from_slice(&src_addr.to_le_bytes());
    out.extend_from_slice(&u32::from(copy).to_le_bytes());
    out.extend_from_slice(&(cur_prot as u32).to_le_bytes());
    out.extend_from_slice(&(max_prot as u32).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
    finalize_mach_msg_size(&mut out);
    out
}

#[inline]
fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn query_task_dyld_info(
    srv: &IokitMigServer,
    caller: &Arc<MachTaskContext>,
    target_port: PortName,
    reply_port: PortName,
) -> (u64, u64, u32) {
    let mut args = [0u8; 8];
    args[0..4].copy_from_slice(&TASK_DYLD_INFO_FLAVOR.to_le_bytes());
    args[4..8].copy_from_slice(&TASK_DYLD_INFO_COUNT.to_le_bytes());
    let rep = srv.handle_request_packet(
        caller,
        &build_simple_req(MIG_TASK_INFO, target_port, reply_port, &args),
    );
    assert_eq!((rep.len(), rd_i32(&rep, 20), rd_i32(&rep, 32), rd_u32(&rep, 36)), (60, 3505, 0, TASK_DYLD_INFO_COUNT));
    (rd_u64(&rep, 40), rd_u64(&rep, 48), rd_u32(&rep, 56))
}

#[test]
fn test_phase55_task_dyld_info_3405_and_exec_transition_lifecycle() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = MachTaskContext::new(1, 0, false);
    let inspector = MachTaskContext::new(510, 0, false);
    srv.register_task(&pid1);
    srv.register_task(&inspector);

    let (pid1_port, reply) = {
        let mut ipc = inspector.ipc.lock();
        let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        (tp, ipc.allocate_receive_port())
    };
    assert_eq!(query_task_dyld_info(&srv, &inspector, pid1_port, reply), (0, 0, DYLD_ALL_IMAGE_INFOS_64));

    // `execve` initial seed -> `SYS_proc_info(15)` in-cache transition (`0x7FF842E65880`, `0x170`).
    pid1.set_dyld_all_image_info(0x0000_0001_080D_7000, 0x170);
    assert_eq!(query_task_dyld_info(&srv, &inspector, pid1_port, reply), (0x1_080D_7000, 0x170, 1));
    let in_cache_va: u64 = 0x0000_7FF8_42E6_5880;
    pid1.set_dyld_all_image_info(in_cache_va, 0x170);
    assert_eq!(query_task_dyld_info(&srv, &inspector, pid1_port, reply), (in_cache_va, 0x170, 1));

    // Child inheritance + independent `execve` reset/re-seed without mutating parent (`pid 1`).
    let child = MachTaskContext::new(204, 0, false);
    let (parent_addr, parent_sz) = pid1.dyld_all_image_info();
    child.set_dyld_all_image_info(parent_addr, parent_sz);
    srv.register_task(&child);
    let child_port = inspector
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 204, uid: 0 }))
        .unwrap();
    assert_eq!(query_task_dyld_info(&srv, &inspector, child_port, reply), (in_cache_va, 0x170, 1));

    let mut reg_payload = [0u8; 16];
    reg_payload[0..8].copy_from_slice(&0x0000_0001_084D_7000u64.to_le_bytes());
    reg_payload[8..16].copy_from_slice(&0x170u64.to_le_bytes());
    let rep_reg = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_TASK_REGISTER_DYLD_IMAGE_INFOS, child_port, reply, &reg_payload),
    );
    assert_eq!(rd_i32(&rep_reg, 32), 0);
    assert_eq!(query_task_dyld_info(&srv, &inspector, child_port, reply), (0x1_084D_7000, 0x170, 1));
    assert_eq!(query_task_dyld_info(&srv, &inspector, pid1_port, reply), (in_cache_va, 0x170, 1));
}

#[test]
fn test_phase55_libdyld_cross_task_mach_vm_remap_new_4821_unaligned_and_dealloc_4801() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = MachTaskContext::new(1, 0, false);
    let vmmap = MachTaskContext::new(511, 0, false);
    srv.register_task(&pid1);
    srv.register_task(&vmmap);

    let remote_page = pid1.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 4096, 0xFFF, VmProt::RW).unwrap();
    let remote_info_va = remote_page + 0x880;
    let mut infos = vec![0u8; DARWIN25_ALL_IMAGE_INFOS_SIZE];
    infos[0..4].copy_from_slice(&17u32.to_le_bytes()); // version = 17 (> 14)
    infos[4..8].copy_from_slice(&3u32.to_le_bytes()); // infoArrayCount = 3
    infos[0x68..0x70].copy_from_slice(&0x0000_7FF8_0038_5000u64.to_le_bytes());
    pid1.vm.lock().write_user_bytes(remote_info_va, &infos).unwrap();

    let (self_port, pid1_port, reply) = {
        let mut ipc = vmmap.ipc.lock();
        let sp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 511, uid: 0 })).unwrap();
        let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        (sp, tp, ipc.allocate_receive_port())
    };

    let req = build_remap_new_req(
        self_port,
        reply,
        pid1_port,
        0,
        DARWIN25_ALL_IMAGE_INFOS_SIZE as u64,
        0,
        0x61,
        remote_info_va,
        true,
        0,
        1,
    );
    let rep = srv.handle_request_packet(&vmmap, &req);
    assert_eq!((rep.len(), rd_i32(&rep, 20), rd_i32(&rep, 32)), (52, 4921, 0));
    let out_va = rd_u64(&rep, 36);
    assert_eq!((out_va & 0xFFF, rd_u32(&rep, 44), rd_u32(&rep, 48)), (0x880, 1, 1));
    assert_eq!(vmmap.vm.lock().read_user_bytes(out_va, DARWIN25_ALL_IMAGE_INFOS_SIZE).unwrap(), infos);

    let mut dealloc_args = [0u8; 16];
    dealloc_args[0..8].copy_from_slice(&out_va.to_le_bytes());
    dealloc_args[8..16].copy_from_slice(&(DARWIN25_ALL_IMAGE_INFOS_SIZE as u64).to_le_bytes());
    let rep_dealloc = srv.handle_request_packet(
        &vmmap,
        &build_simple_req(MIG_MACH_VM_DEALLOCATE, self_port, reply, &dealloc_args),
    );
    assert_eq!(rd_i32(&rep_dealloc, 32), 0);
    assert_eq!(vmmap.vm.lock().read_user_bytes(out_va, 4), Err(KernReturn::InvalidAddress));
}

#[test]
fn test_phase55_with_remote_cstring_boundary_probe_and_dead_src_task_rejection() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = MachTaskContext::new(1, 0, false);
    let vmmap = MachTaskContext::new(512, 0, false);
    srv.register_task(&pid1);
    srv.register_task(&vmmap);

    let str_page: u64 = 0x0000_0001_4000_0000;
    pid1.vm.lock().map_mach_vm_anonymous_lazy(str_page, false, true, 4096, 0, VmProt::RW).unwrap();
    let remote_cstr_va = str_page + 0xFD0;
    pid1.vm.lock().write_user_bytes(remote_cstr_va, b"/sbin/launchd\0").unwrap();
    pid1.vm.lock().mprotect_region(str_page, 4096, VmProt::RO).unwrap();

    let (self_port, pid1_port, dead_port, host_port, reply) = {
        let mut ipc = vmmap.ipc.lock();
        let sp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 512, uid: 0 })).unwrap();
        let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        let dp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 9999, uid: 0 })).unwrap();
        let hp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap();
        (sp, tp, dp, hp, ipc.allocate_receive_port())
    };

    // 1. `0x400`-byte probe crosses into unmapped `str_page + 0x1000` -> `KERN_INVALID_ADDRESS` (`1`).
    let rep_over = srv.handle_request_packet(
        &vmmap,
        &build_remap_new_req(self_port, reply, pid1_port, 0, 0x400, 0, 0x61, remote_cstr_va, true, 0, 1),
    );
    assert_eq!((rep_over.len(), rd_i32(&rep_over, 32)), (36, KernReturn::InvalidAddress.code()));

    // 2. Page-clamped retry (`size = 0x1000 - 0xFD0 = 0x30`) succeeds and yields `"/sbin/launchd"`.
    let clamped = 0x1000 - (remote_cstr_va & 0xFFF);
    let rep_ok = srv.handle_request_packet(
        &vmmap,
        &build_remap_new_req(self_port, reply, pid1_port, 0, clamped, 0, 0x61, remote_cstr_va, true, 0, 1),
    );
    assert_eq!((rep_ok.len(), rd_i32(&rep_ok, 32)), (52, 0));
    let out_str_va = rd_u64(&rep_ok, 36);
    assert_eq!(out_str_va & 0xFFF, 0xFD0);
    assert_eq!(vmmap.vm.lock().read_user_cstring(out_str_va, 48).unwrap(), "/sbin/launchd");

    // 3. Stale/exited `src_task` (`pid = 9999`) -> `KERN_FAILURE`; non-task (`Host`) -> `KERN_INVALID_ARGUMENT`.
    let rep_dead = srv.handle_request_packet(
        &vmmap,
        &build_remap_new_req(self_port, reply, dead_port, 0, 64, 0, 0x61, str_page, true, 0, 1),
    );
    assert_eq!(rd_i32(&rep_dead, 32), KernReturn::Failure.code());
    let rep_host = srv.handle_request_packet(
        &vmmap,
        &build_remap_new_req(self_port, reply, host_port, 0, 64, 0, 0x61, str_page, true, 0, 1),
    );
    assert_eq!(rd_i32(&rep_host, 32), KernReturn::InvalidArgument.code());
}
