#![forbid(unsafe_code)]

//! Phase LIII (`M264`, `v52.0.0`) — Darwin 25 (`macOS 26.7.3`) Native Profiling & Introspection
//! CLI Suite (`lsmp`, `vmmap`, `top -l 1`, `atos`, `symbols`, `heap`, `leaks`) MIG Wire Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::voucher::create_voucher_send_right_from_raw_recipes;
use rxnu_mach::voucher_consts::{
    MACH_VOUCHER_ATTR_KEY_USER_DATA, MACH_VOUCHER_ATTR_USER_DATA_STORE,
};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::voucher_mig::MIG_MACH_VOUCHER_DEBUG_INFO;
use rxnu_mig_iokit::*;

fn build_req(msgh_id: i32, remote: PortName, reply: PortName, payload_after_ndr: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_after_ndr.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload_after_ndr.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload_after_ndr);
    }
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

#[test]
fn test_phase53_ool_ports_reply_mapped_rw_for_lsmp_inplace_sorting() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = MachTaskContext::new(1, 0, false);
    let target = MachTaskContext::new(205, 501, false);
    let caller = MachTaskContext::new(310, 0, false);
    srv.register_task(&pid1);
    srv.register_task(&target);
    srv.register_task(&caller);

    let (pset_port, target_port, reply_port) = {
        let mut ipc = caller.ipc.lock();
        let pp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 205, uid: 501 }))
            .unwrap();
        (pp, tp, ipc.allocate_receive_port())
    };

    // 1. `MIG 4010` (`processor_set_tasks_with_flavor`, `TASK_FLAVOR_INSPECT = 2`)
    let rep_4010 = srv.handle_request_packet(
        &caller,
        &build_req(MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR, pset_port, reply_port, &2u32.to_le_bytes()),
    );
    assert!(MachMsgHeaderWire::decode(&rep_4010).unwrap().is_complex());
    assert_eq!(rep_4010.len(), 56);
    let tasks_va = rd_u64(&rep_4010, 28);
    let (desc_cnt, tasks_cnt) = (rd_u32(&rep_4010, 40) as usize, rd_u32(&rep_4010, 52) as usize);
    assert_eq!(desc_cnt, tasks_cnt);
    assert!(tasks_cnt >= 3);
    assert_eq!(
        caller.vm.lock().query_vm_region(tasks_va).map(|(_, _, p)| p),
        Some(VmProt::RW),
        "encode_ool_ports_reply must map OOL port arrays VmProt::RW so lsmp can sort in-place"
    );
    let f = caller.vm.lock().read_user_bytes(tasks_va, 8).unwrap();
    let swapped = [f[4], f[5], f[6], f[7], f[0], f[1], f[2], f[3]];
    caller
        .vm
        .lock()
        .write_user_bytes(tasks_va, &swapped)
        .expect("in-place mach_port_t swap on MIG 4010 OOL array must succeed without err=0x7");

    // 2. `MIG 3402` (`task_threads`)
    let rep_3402 =
        srv.handle_request_packet(&caller, &build_req(MIG_TASK_THREADS, target_port, reply_port, &[]));
    assert_eq!(rep_3402.len(), 56);
    let threads_va = rd_u64(&rep_3402, 28);
    assert_eq!(caller.vm.lock().query_vm_region(threads_va).map(|(_, _, p)| p), Some(VmProt::RW));
    caller
        .vm
        .lock()
        .write_user_bytes(threads_va, &0x1234_5678u32.to_le_bytes())
        .expect("in-place write on MIG 3402 OOL thread port array must succeed");
}

#[test]
fn test_phase53_pid1_launchd_suspend_guard_vs_normal_pid200() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = MachTaskContext::new(1, 0, false);
    let pid200 = MachTaskContext::new(200, 501, false);
    let caller = MachTaskContext::new(320, 0, false);
    srv.register_task(&pid1);
    srv.register_task(&pid200);
    srv.register_task(&caller);

    let (tid1, tid200) = ((1u64 << 16) | 1, (200u64 << 16) | 1);
    let (p1_task_port, p1_thr_port, p200_task_port, p200_thr_port, reply_port) = {
        let mut ipc = caller.ipc.lock();
        let t1 = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        let th1 = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { pid: 1, tid: tid1 }))
            .unwrap();
        let t200 = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 200, uid: 501 }))
            .unwrap();
        let th200 = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Thread { pid: 200, tid: tid200 }))
            .unwrap();
        (t1, th1, t200, th200, ipc.allocate_receive_port())
    };

    // PID 1 (`launchd`) must NEVER be suspended by `3407`, `3436`, `3605`, or `3600`!
    let rep_3407_p1 = srv.handle_request_packet(&caller, &build_req(3407, p1_task_port, reply_port, &[]));
    assert_eq!(rd_i32(&rep_3407_p1, 32), 0);
    assert!(!pid1.is_suspended());

    let rep_3436_p1 = srv.handle_request_packet(&caller, &build_req(3436, p1_task_port, reply_port, &[]));
    let hdr_3436_p1 = MachMsgHeaderWire::decode(&rep_3436_p1).unwrap();
    assert!(hdr_3436_p1.is_complex());
    assert_eq!(hdr_3436_p1.msgh_id, 3536);
    assert_ne!(MachPortDescriptorWire::decode(&rep_3436_p1[28..40]).unwrap().name, PortName::NULL);
    assert!(!pid1.is_suspended());

    for thr_mig in [MIG_THREAD_SUSPEND, MIG_THREAD_TERMINATE] {
        let rep = srv.handle_request_packet(&caller, &build_req(thr_mig, p1_thr_port, reply_port, &[]));
        assert_eq!(rd_i32(&rep, 32), 0);
        assert!(!pid1.is_thread_suspended(tid1));
    }

    // Normal tasks (`PID 200`) suspend and resume across `3407`/`3408`, `3436`/`3437`, and `3605`/`3606`.
    srv.handle_request_packet(&caller, &build_req(3407, p200_task_port, reply_port, &[]));
    assert!(pid200.is_suspended());
    srv.handle_request_packet(&caller, &build_req(3408, p200_task_port, reply_port, &[]));
    assert!(!pid200.is_suspended());

    srv.handle_request_packet(&caller, &build_req(3436, p200_task_port, reply_port, &[]));
    assert!(pid200.is_suspended());
    srv.handle_request_packet(&caller, &build_req(3437, p200_task_port, reply_port, &[]));
    assert!(!pid200.is_suspended());

    srv.handle_request_packet(&caller, &build_req(MIG_THREAD_SUSPEND, p200_thr_port, reply_port, &[]));
    assert!(pid200.is_thread_suspended(tid200));
    srv.handle_request_packet(&caller, &build_req(MIG_THREAD_RESUME, p200_thr_port, reply_port, &[]));
    assert!(!pid200.is_thread_suspended(tid200));
}

#[test]
fn test_phase53_lsmp_3460_3630_exception_ports_info_and_5404_voucher_debug_info() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target = MachTaskContext::new(215, 501, false);
    let caller = MachTaskContext::new(330, 0, false);
    srv.register_task(&target);
    srv.register_task(&caller);

    let (target_task_port, target_thr_port, reply_port) = {
        let mut ipc = caller.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 215, uid: 501 }))
            .unwrap();
        let thp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                pid: 215,
                tid: (215u64 << 16) | 1,
            }))
            .unwrap();
        (tp, thp, ipc.allocate_receive_port())
    };

    // Empty `3460` & `3630`: exact 40-byte (`0x28`) non-complex reply with `masksCnt == 0`.
    for (mig_id, port) in [(3460i32, target_task_port), (3630, target_thr_port)] {
        let rep = srv.handle_request_packet(
            &caller,
            &build_req(mig_id, port, reply_port, &0x7FFEu32.to_le_bytes()),
        );
        let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
        assert!(!hdr.is_complex());
        assert_eq!((hdr.msgh_id, rep.len(), rd_i32(&rep, 32), rd_u32(&rep, 36)), (mig_id + 100, 40, 0, 0));
    }

    // Register 1 exception port on `target` -> `3460` returns `40 + 20 * 1 == 60` bytes (`SameCount`).
    target.set_exception_port(0x0002, Some(IpcPort::new_kobject(KernelObject::Task { pid: 999, uid: 0 })), 3, 7);
    let rep_one = srv.handle_request_packet(
        &caller,
        &build_req(3460, target_task_port, reply_port, &0x7FFEu32.to_le_bytes()),
    );
    assert_eq!(rep_one.len(), 60);
    assert_eq!((rd_u32(&rep_one, 36), rd_u32(&rep_one, 40), rd_u32(&rep_one, 48)), (1, 0x0002, 999));
    assert_ne!(rd_u32(&rep_one, 44), 0);
    assert_eq!((rd_i32(&rep_one, 52), rd_i32(&rep_one, 56)), (3, 7));

    // `MIG 5404` (`mach_voucher_debug_info`): `voucher_name == 0` -> `KernReturn::InvalidName`.
    let mut v_args = [0u8; 8];
    v_args[4..8].copy_from_slice(&5120u32.to_le_bytes());
    let rep_null = srv.handle_request_packet(
        &caller,
        &build_req(MIG_MACH_VOUCHER_DEBUG_INFO, target_task_port, reply_port, &v_args),
    );
    assert_eq!((rep_null.len(), rd_i32(&rep_null, 32)), (36, KernReturn::InvalidName.code()));

    // Mint a real voucher in `target` and inspect it cross-task via `MIG 5404`.
    let mut raw_recipe = Vec::new();
    for w in [MACH_VOUCHER_ATTR_KEY_USER_DATA, MACH_VOUCHER_ATTR_USER_DATA_STORE, 0, 4, 0x5258_4E55] {
        raw_recipe.extend_from_slice(&w.to_le_bytes());
    }
    let vport = create_voucher_send_right_from_raw_recipes(&target, &raw_recipe).unwrap();
    v_args[0..4].copy_from_slice(&vport.raw().to_le_bytes());
    let rep_ok = srv.handle_request_packet(
        &caller,
        &build_req(MIG_MACH_VOUCHER_DEBUG_INFO, target_task_port, reply_port, &v_args),
    );
    let hdr_5404 = MachMsgHeaderWire::decode(&rep_ok).unwrap();
    assert!(!hdr_5404.is_complex());
    assert_eq!((hdr_5404.msgh_id, rd_i32(&rep_ok, 32), rd_u32(&rep_ok, 36), rep_ok.len()), (5504, 0, 20, 60));
    assert_eq!(&rep_ok[40..60], raw_recipe.as_slice());
}

#[test]
fn test_phase53_vmmap_4804_4807_4808_4814_4820_corpse_notsup_and_3405_94words() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let self_task = MachTaskContext::new(400, 501, false);
    srv.register_task(&self_task);

    let (self_port, reply_port) = {
        let mut ipc = self_task.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 400, uid: 501 }))
            .unwrap();
        (sp, ipc.allocate_receive_port())
    };

    let src_va = self_task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW).unwrap();
    let dst_va = self_task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW).unwrap();
    let pattern = b"DARWIN25_VMMAP_SELF_INTROSPECTION_OK";
    self_task.vm.lock().write_user_bytes(src_va, pattern).unwrap();

    // 1. `MIG 4804` (`__kernelrpc_mach_vm_read`) on `target == caller` (deadlock-safe + `VmProt::RW` OOL).
    let mut args_4804 = [0u8; 16];
    args_4804[0..8].copy_from_slice(&src_va.to_le_bytes());
    args_4804[8..16].copy_from_slice(&(pattern.len() as u64).to_le_bytes());
    let rep_4804 = srv.handle_request_packet(&self_task, &build_req(4804, self_port, reply_port, &args_4804));
    assert_eq!(rep_4804.len(), 56);
    let ool = MachOolDescriptor64Wire::decode(&rep_4804[28..44]).unwrap();
    assert_eq!((ool.size as usize, rd_u32(&rep_4804, 52) as usize), (pattern.len(), pattern.len()));
    assert_eq!(self_task.vm.lock().query_vm_region(ool.address).map(|(_, _, p)| p), Some(VmProt::RW));
    assert_eq!(self_task.vm.lock().read_user_bytes(ool.address, pattern.len()).unwrap(), pattern);

    // 2. `MIG 4807` (`mach_vm_copy`) & `MIG 4808` (`mach_vm_read_overwrite`, `target == caller`).
    let mut args_copy = [0u8; 24];
    args_copy[0..8].copy_from_slice(&src_va.to_le_bytes());
    args_copy[8..16].copy_from_slice(&(pattern.len() as u64).to_le_bytes());
    args_copy[16..24].copy_from_slice(&dst_va.to_le_bytes());
    let rep_4807 = srv.handle_request_packet(&self_task, &build_req(4807, self_port, reply_port, &args_copy));
    assert_eq!((rep_4807.len(), rd_i32(&rep_4807, 32)), (36, 0));
    assert_eq!(self_task.vm.lock().read_user_bytes(dst_va, pattern.len()).unwrap(), pattern);

    args_copy[16..24].copy_from_slice(&(dst_va + 256).to_le_bytes());
    let rep_4808 = srv.handle_request_packet(&self_task, &build_req(4808, self_port, reply_port, &args_copy));
    assert_eq!((rep_4808.len(), rd_i32(&rep_4808, 32), rd_u64(&rep_4808, 36) as usize), (44, 0, pattern.len()));
    assert_eq!(self_task.vm.lock().read_user_bytes(dst_va + 256, pattern.len()).unwrap(), pattern);

    // 3. `MIG 4814` (`mach_vm_page_query`) & `MIG 4820` (`mach_vm_page_range_query`).
    let rep_4814 = srv.handle_request_packet(&self_task, &build_req(4814, self_port, reply_port, &src_va.to_le_bytes()));
    assert_eq!((rep_4814.len(), rd_i32(&rep_4814, 40)), (44, 1));
    assert_ne!(rd_i32(&rep_4814, 36) & 0x1, 0);

    let disp_out_va = dst_va + 1024;
    let mut args_4820 = [0u8; 32];
    args_4820[0..8].copy_from_slice(&src_va.to_le_bytes());
    args_4820[8..16].copy_from_slice(&8192u64.to_le_bytes());
    args_4820[16..24].copy_from_slice(&disp_out_va.to_le_bytes());
    args_4820[24..32].copy_from_slice(&2u64.to_le_bytes());
    let rep_4820 = srv.handle_request_packet(&self_task, &build_req(4820, self_port, reply_port, &args_4820));
    assert_eq!((rep_4820.len(), rd_u64(&rep_4820, 36)), (44, 2));
    let disp_raw = self_task.vm.lock().read_user_bytes(disp_out_va, 8).unwrap();
    assert_ne!(rd_i32(&disp_raw, 0) & 0x1, 0);
    assert_eq!(rd_i32(&disp_raw, 4), 0);

    // 4. `MIG 227/3442/3450` -> `KernReturn::NotSupported` (`46`), and `MIG 3405` `TASK_VM_INFO` == `94` words.
    for mig_id in [227i32, 3442, 3450] {
        let rep = srv.handle_request_packet(&self_task, &build_req(mig_id, self_port, reply_port, &[]));
        assert_eq!((rep.len(), rd_i32(&rep, 32)), (36, KernReturn::NotSupported.code()));
    }
    let mut args_3405 = [0u8; 8];
    args_3405[0..4].copy_from_slice(&22u32.to_le_bytes());
    args_3405[4..8].copy_from_slice(&94u32.to_le_bytes());
    let rep_3405 = srv.handle_request_packet(&self_task, &build_req(MIG_TASK_INFO, self_port, reply_port, &args_3405));
    assert_eq!((rd_i32(&rep_3405, 32), rd_u32(&rep_3405, 36)), (0, 94));
}
