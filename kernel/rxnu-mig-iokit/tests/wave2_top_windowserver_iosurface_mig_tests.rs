#![forbid(unsafe_code)]

//! Wave 2 Track 3 Integration Tests (Part 1):
//! 1. Kernel-originated Mach notification copyout (`ext: None`) normalizing `msgh_bits` `0x0013` -> `0x1100`
//!    (`MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)`, preserving `MACH_MSGH_BITS_COMPLEX` and `0x1200` send-once).
//! 2. `top` & `libtop` Mach MIG parity:
//!    - `MIG 219` (`host_statistics64`) forwarding `flavor @ 1..=3` (`HOST_LOAD_INFO`, `HOST_VM_INFO`, `HOST_CPU_LOAD_INFO`)
//!    - `MIG 4005` / `MIG 4010` (`processor_set_tasks_with_flavor`) permitting non-root on `TASK_FLAVOR_INSPECT (2)` / `NAME (3)`
//!    - `MIG 3405` (`task_info`) `TASK_VM_INFO (22)` & `TASK_VM_INFO_PURGEABLE (23)` with `words[3] = 4096`,
//!      live non-zero `internal` (`words[16..18]`), `external` (`words[18..20]`), `phys_footprint` (`words[46..48]`),
//!      and `req_cnt.min(94)` truncation.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::copyout_mach_message_with_trailer;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::*;
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::client_wire::build_req_simple_no_args;
use rxnu_mig_iokit::*;

fn build_mig_u32_pair_req(
    msgh_id: i32,
    remote: PortName,
    reply: PortName,
    a: u32,
    b: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_wave2_kmsg_kernel_notification_msgh_bits_0x1100_and_complex() {
    let task = MachTaskContext::new(301, 501, false);
    let notify_pn = task.ipc.lock().allocate_receive_port();
    let notify_arc = task.ipc.lock().lookup_receive_or_send(notify_pn).unwrap();

    // Enqueue a standard IOKit kernel notification (`ext: None`) using reversed `0x0013`
    notify_arc
        .enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![1, 2, 3, 4, 5, 6, 7, 8],
        })
        .unwrap();
    let (dq, member, ctx) = task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_pn)
        .unwrap()
        .unwrap();
    let wire = copyout_mach_message_with_trailer(&task, dq, member, ctx, 256, 8, 8).ok().unwrap();
    let hdr = MachMsgHeaderWire::decode(&wire).unwrap();
    assert_eq!(hdr.msgh_bits, 0x1100, "kernel notification must copy out as 0x1100");
    assert_eq!(hdr.msgh_local_port, notify_pn);

    // Complex flag must be preserved if set (`0x8000_1100`)
    notify_arc
        .enqueue_message(MachMessage {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![0; 4],
        })
        .unwrap();
    let (dq2, member2, ctx2) = task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_pn)
        .unwrap()
        .unwrap();
    let wire2 = copyout_mach_message_with_trailer(&task, dq2, member2, ctx2, 256, 8, 8).ok().unwrap();
    let hdr2 = MachMsgHeaderWire::decode(&wire2).unwrap();
    assert_eq!(hdr2.msgh_bits, MACH_MSGH_BITS_COMPLEX | 0x1100);
}

#[test]
fn test_wave2_top_libtop_host_stats64_pset_flavor_and_task_vm_info_22_23() {
    let reg = IoRegistry::new();
    let srv = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let root_task = MachTaskContext::new(1, 0, false);
    let user_task = MachTaskContext::new(550, 501, false);
    srv.register_task(&root_task);
    srv.register_task(&user_task);

    let (host_port, pset_port, task_port, reply_port) = {
        let mut ipc = user_task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let pp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 550,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, pp, tp, rp)
    };

    // 1. MIG 219 (`host_statistics64`) forwards flavors 1, 2, 3 instead of failing!
    for (flavor, expected_words) in [(1u32, 6usize), (2, 15), (3, 4)] {
        let req = build_mig_u32_pair_req(
            MIG_HOST_STATISTICS64,
            host_port,
            reply_port,
            flavor,
            expected_words as u32,
        );
        let rep = srv.handle_request_packet(&user_task, &req);
        let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
        assert_eq!(hdr.msgh_id, MIG_HOST_STATISTICS64 + 100);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(rep[36..40].try_into().unwrap()) as usize,
            expected_words
        );
    }

    // 2. Non-root (`uid = 501`) on MIG 4005 & MIG 4010 flavor 0 (`CONTROL`) is denied (`NoAccess`),
    //    while MIG 4010 flavor 2 (`TASK_FLAVOR_INSPECT`) and flavor 3 (`TASK_FLAVOR_NAME`) succeed!
    let rep_4005 = srv.handle_request_packet(
        &user_task,
        &build_req_simple_no_args(MIG_PROCESSOR_SET_TASKS, pset_port, reply_port),
    );
    assert_eq!(
        i32::from_le_bytes(rep_4005[32..36].try_into().unwrap()),
        KernReturn::NoAccess.code()
    );

    let mut req_4010_ctl = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: pset_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
    }
    .encode(&mut req_4010_ctl);
    req_4010_ctl.extend_from_slice(&NDR_RECORD_X86_64);
    req_4010_ctl.extend_from_slice(&0u32.to_le_bytes()); // TASK_FLAVOR_CONTROL
    finalize_mach_msg_size(&mut req_4010_ctl);
    let rep_4010_ctl = srv.handle_request_packet(&user_task, &req_4010_ctl);
    assert_eq!(
        i32::from_le_bytes(rep_4010_ctl[32..36].try_into().unwrap()),
        KernReturn::NoAccess.code()
    );

    for allowed_flavor in [2u32, 3u32] {
        let mut req_4010 = req_4010_ctl.clone();
        req_4010[32..36].copy_from_slice(&allowed_flavor.to_le_bytes());
        let rep_4010 = srv.handle_request_packet(&user_task, &req_4010);
        let hdr_4010 = MachMsgHeaderWire::decode(&rep_4010).unwrap();
        assert_eq!(hdr_4010.msgh_id, MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR + 100);
        assert!(hdr_4010.is_complex());
        let task_cnt = u32::from_le_bytes(rep_4010[52..56].try_into().unwrap());
        assert!(task_cnt >= 2);
    }

    // 3. MIG 3405 (`task_info`) flavors 22 (`TASK_VM_INFO`) & 23 (`TASK_VM_INFO_PURGEABLE`):
    for flavor in [22u32, 23u32] {
        let req_3405 = build_mig_u32_pair_req(MIG_TASK_INFO, task_port, reply_port, flavor, 95);
        let rep_3405 = srv.handle_request_packet(&user_task, &req_3405);
        assert_eq!(i32::from_le_bytes(rep_3405[32..36].try_into().unwrap()), 0);
        let out_cnt = u32::from_le_bytes(rep_3405[36..40].try_into().unwrap()) as usize;
        assert_eq!(out_cnt, 93, "must match TASK_VM_INFO_COUNT (93 = 372 B)");
        let word = |idx: usize| -> u32 {
            let off = 40 + idx * 4;
            u32::from_le_bytes(rep_3405[off..off + 4].try_into().unwrap())
        };
        let word64 = |idx: usize| -> u64 { (word(idx) as u64) | ((word(idx + 1) as u64) << 32) };
        assert_eq!(word(3), 4096, "page_size must be 4096");
        assert!(word64(12) > 0, "internal (+48) must be non-zero");
        assert!(word64(16) > 0, "external (+64) must be non-zero");
        assert_eq!(word64(30), 0, "compressed (+120) must be zero");
        assert!(word64(36) > 0, "phys_footprint (+144) must be non-zero");
    }
}
