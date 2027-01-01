#![forbid(unsafe_code)]

//! Wave 4 Track 6: Darwin 25 `MIG 201` (`host_kernel_version`), `MIG 3405` (`task_info`
//! flavors 13/15/16/19), and `IOSurface` VA cache lifecycle tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::consts::{MIG_HOST_KERNEL_VERSION, MIG_TASK_INFO};
use rxnu_mig_iokit::{
    cleanup_iosurface_va_cache_for_pid, iosurface_va_cache_count_for_pid, IokitMigServer,
};

fn build_mig_req(msgh_id: i32, dest: PortName, reply: PortName, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: dest,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut msg);
    if !payload.is_empty() {
        msg.extend_from_slice(&NDR_RECORD_X86_64);
        msg.extend_from_slice(payload);
    }
    finalize_mach_msg_size(&mut msg);
    msg
}

fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[test]
fn wave4_mig_201_reports_darwin_25_6_0() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(4001, 501, false);
    srv.register_task(&task);
    let (host_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap(),
            ipc.allocate_receive_port(),
        )
    };
    let req = build_mig_req(MIG_HOST_KERNEL_VERSION, host_port, reply_port, &[]);
    let rep = srv.handle_request_packet(&task, &req);
    assert_eq!(rd_i32(&rep, 32), 0);
    let s = core::str::from_utf8(&rep[44..]).unwrap_or("");
    assert!(s.contains("25.6.0"), "expected 25.6.0 in version banner, got: {s:?}");
}

#[test]
fn wave4_mig_3405_task_info_flavors_13_15_16_19() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(4002, 501, false);
    srv.register_task(&task);
    let (task_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 4002, uid: 501 }))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };
    let expected_tok = task.current_audit_token().vals;

    for (flavor, req_cnt, expect_cnt) in [(13u32, 2u32, 2usize), (15, 8, 8), (16, 4, 4), (19, 12, 12)] {
        let mut args = [0u8; 8];
        args[0..4].copy_from_slice(&flavor.to_le_bytes());
        args[4..8].copy_from_slice(&req_cnt.to_le_bytes());
        let req = build_mig_req(MIG_TASK_INFO, task_port, reply_port, &args);
        let rep = srv.handle_request_packet(&task, &req);
        assert_eq!(rd_i32(&rep, 32), 0, "flavor {flavor} rc");
        let out_cnt = rd_u32(&rep, 36) as usize;
        assert_eq!(out_cnt, expect_cnt, "flavor {flavor} word count");
        if flavor == 13 {
            assert_eq!(rd_u32(&rep, 40), expected_tok[1]);
            assert_eq!(rd_u32(&rep, 44), expected_tok[2]);
        } else if flavor == 15 {
            for (i, &w) in expected_tok.iter().enumerate() {
                assert_eq!(rd_u32(&rep, 40 + i * 4), w, "audit_token[{i}]");
            }
        }
    }
}

#[test]
fn wave4_iosurface_va_cache_cleanup_empty_pid() {
    cleanup_iosurface_va_cache_for_pid(99_991);
    assert_eq!(iosurface_va_cache_count_for_pid(99_991), 0);
}
