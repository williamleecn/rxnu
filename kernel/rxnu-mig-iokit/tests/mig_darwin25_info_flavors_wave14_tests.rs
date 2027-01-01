//! Wave 14 Track 4: Darwin 25 Core Mach MIG `host_info` (200), `task_info` (3405),
//! `thread_info` (3603/3612) missing flavors + `host_special_ports` `IrqRwLock` +
//! 0-lock empty fast-path + 8-thread `Barrier` concurrent stress tests.

use std::sync::{Arc, Barrier};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX,
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{
    IpcPort, KernelObject, PortName, TASK_BOOTSTRAP_PORT,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_HOST_GET_SPECIAL_PORT, MIG_HOST_INFO, MIG_TASK_GET_SPECIAL_PORT,
    MIG_TASK_INFO, MIG_TASK_SET_SPECIAL_PORT, MIG_THREAD_GET_STATE, MIG_THREAD_INFO,
};

fn make_server_and_task(pid: u32, uid: u32) -> (Arc<IokitMigServer>, Arc<MachTaskContext>) {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let srv = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(pid, uid, false);
    (srv, task)
}

fn build_info_req(
    msgh_id: i32,
    remote: PortName,
    local: PortName,
    flavor: u32,
    count: u32,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 40,
        msgh_remote_port: remote,
        msgh_local_port: local,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&NDR_RECORD_X86_64);
    pkt.extend_from_slice(&flavor.to_le_bytes());
    pkt.extend_from_slice(&count.to_le_bytes());
    pkt
}

fn parse_word_array_reply(rep: &[u8]) -> (i32, Vec<u32>) {
    assert!(rep.len() >= 40, "reply too short: {}", rep.len());
    let ret = i32::from_le_bytes(rep[32..36].try_into().unwrap());
    let cnt = u32::from_le_bytes(rep[36..40].try_into().unwrap()) as usize;
    assert!(rep.len() >= 40 + cnt * 4, "reply payload truncated");
    let mut words = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let off = 40 + i * 4;
        words.push(u32::from_le_bytes(rep[off..off + 4].try_into().unwrap()));
    }
    (ret, words)
}

#[test]
fn host_info_200_darwin25_flavors() {
    let (srv, task) = make_server_and_task(100, 501);
    let host_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    // HOST_SCHED_INFO = 3 -> [min_timeout=1, min_quantum=10]
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 3, 2)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w, vec![1, 10]);

    // HOST_RESOURCE_SIZES = 4 -> 5 words
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 4, 5)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w.len(), 5);
    assert!(w.iter().all(|&x| x > 0));

    // HOST_PRIORITY_INFO = 5 -> 8 words
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 5, 8)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w, vec![80, 63, 47, 31, 0, 0, 0, 95]);

    // HOST_VM_PURGABLE = 9 -> 68 words
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 9, 68)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w.len(), 68);

    // HOST_DEBUG_INFO_INTERNAL = 10 -> 4 words
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 10, 4)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w.len(), 4);
    assert_eq!(w[0], 0x0F);

    // HOST_CAN_HAS_DEBUGGER = 11 -> [1]
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 11, 1)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w, vec![1]);

    // HOST_PREFERRED_USER_ARCH = 12 -> [CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL]
    let (ret, w) = parse_word_array_reply(
        &srv.handle_request_packet(&task, &build_info_req(MIG_HOST_INFO, host_port, reply_port, 12, 2)),
    );
    assert_eq!(ret, 0);
    assert_eq!(w, vec![0x0100_0007, 3]);
}

#[test]
fn task_info_3405_darwin25_flavors() {
    let (srv, task) = make_server_and_task(200, 501);
    let task_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: 200,
            uid: 501,
        }))
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    for (flavor, expected_len) in [
        (13u32, 2usize), // TASK_SECURITY_TOKEN
        (16, 4),         // TASK_AFFINITY_TAG_INFO
        (18, 10),        // TASK_BASIC_INFO_64_2
        (19, 12),        // TASK_EXTMOD_INFO
        (25, 4),         // TASK_WAIT_STATE_INFO
        (28, 1),         // TASK_FLAGS_INFO
        (32, 1),         // TASK_SECURITY_CONFIG_INFO
        (33, 1),         // TASK_IPC_SPACE_POLICY_INFO
    ] {
        let req = build_info_req(MIG_TASK_INFO, task_port, reply_port, flavor, expected_len as u32);
        let (ret, w) = parse_word_array_reply(&srv.handle_request_packet(&task, &req));
        assert_eq!(ret, 0, "task_info flavor {flavor} failed");
        assert_eq!(w.len(), expected_len, "task_info flavor {flavor} length mismatch");
        if flavor == 28 {
            assert_ne!(w[0] & 0x1, 0, "TF_LP64 must be set");
        }
    }
}

#[test]
fn thread_info_3603_3612_sched_flavors() {
    let (srv, task) = make_server_and_task(300, 501);
    let thr_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
            pid: 300,
            tid: 0x0012_3456,
        }))
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();

    for mig_id in [MIG_THREAD_GET_STATE, MIG_THREAD_INFO] {
        // THREAD_SCHED_TIMESHARE_INFO = 10 -> [63, 31, 31, 0, 0]
        let (ret, w) = parse_word_array_reply(
            &srv.handle_request_packet(&task, &build_info_req(mig_id, thr_port, reply_port, 10, 5)),
        );
        assert_eq!(ret, 0);
        assert_eq!(w, vec![63, 31, 31, 0, 0]);

        // THREAD_SCHED_RR_INFO = 11 -> [63, 31, 10, 0, 0]
        let (ret, w) = parse_word_array_reply(
            &srv.handle_request_packet(&task, &build_info_req(mig_id, thr_port, reply_port, 11, 5)),
        );
        assert_eq!(ret, 0);
        assert_eq!(w, vec![63, 31, 10, 0, 0]);

        // THREAD_SCHED_FIFO_INFO = 12 -> [63, 31, 0]
        let (ret, w) = parse_word_array_reply(
            &srv.handle_request_packet(&task, &build_info_req(mig_id, thr_port, reply_port, 12, 3)),
        );
        assert_eq!(ret, 0);
        assert_eq!(w, vec![63, 31, 0]);
    }
}

#[test]
fn host_special_ports_zero_lock_empty_and_8_thread_stress() {
    let (srv, pid1) = make_server_and_task(1, 0);
    let (_, child) = make_server_and_task(400, 501);

    // 0-lock empty fast-path check
    assert_eq!(srv.active_host_special_ports_count(), 0);
    let host_port_child = child
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .unwrap();
    let reply_child = child.ipc.lock().allocate_receive_port();
    let task_port_child = child
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: 400,
            uid: 501,
        }))
        .unwrap();

    // Lookup TASK_BOOTSTRAP_PORT while host_special_ports is empty -> succeeds via 0-lock fallback
    let mut get_sp = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 36,
        msgh_remote_port: task_port_child,
        msgh_local_port: reply_child,
        msgh_voucher_port: 0,
        msgh_id: MIG_TASK_GET_SPECIAL_PORT,
    }
    .encode(&mut get_sp);
    get_sp.extend_from_slice(&NDR_RECORD_X86_64);
    get_sp.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
    let rep = srv.handle_request_packet(&child, &get_sp);
    assert_eq!(i32::from_le_bytes(rep[20..24].try_into().unwrap()), MIG_TASK_GET_SPECIAL_PORT + 100);
    assert_eq!(srv.active_host_special_ports_count(), 0);

    // Register bootstrap port on PID 1 via MIG_TASK_SET_SPECIAL_PORT (3410) -> populates host_special_ports
    let pid1_task_port = pid1
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 }))
        .unwrap();
    let pid1_bp = pid1.ipc.lock().allocate_receive_port();
    let pid1_reply = pid1.ipc.lock().allocate_receive_port();
    let mut set_sp = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 52,
        msgh_remote_port: pid1_task_port,
        msgh_local_port: pid1_reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_TASK_SET_SPECIAL_PORT,
    }
    .encode(&mut set_sp);
    set_sp.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: pid1_bp,
        disposition: MACH_MSG_TYPE_MAKE_SEND,
    }
    .encode(&mut set_sp);
    set_sp.extend_from_slice(&NDR_RECORD_X86_64);
    set_sp.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
    let set_rep = srv.handle_request_packet(&pid1, &set_sp);
    assert_eq!(i32::from_le_bytes(set_rep[32..36].try_into().unwrap()), 0);
    assert_eq!(srv.active_host_special_ports_count(), 1);

    // 8-thread Barrier concurrent stress across host_info, task_info, thread_info, and host_get_special_port
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u32 {
        let s = Arc::clone(&srv);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let t = MachTaskContext::new(500 + tid, 501, false);
            let hp = t
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap();
            let tp = t
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                    pid: 500 + tid,
                    uid: 501,
                }))
                .unwrap();
            let thp = t
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                    pid: 500 + tid,
                    tid: (500 + tid) as u64,
                }))
                .unwrap();
            let rp = t.ipc.lock().allocate_receive_port();
            b.wait();
            for _ in 0..64 {
                let (ret, w) = parse_word_array_reply(
                    &s.handle_request_packet(&t, &build_info_req(MIG_HOST_INFO, hp, rp, 12, 2)),
                );
                assert_eq!((ret, w.as_slice()), (0, [0x0100_0007, 3].as_slice()));

                let (ret, w) = parse_word_array_reply(
                    &s.handle_request_packet(&t, &build_info_req(MIG_TASK_INFO, tp, rp, 32, 1)),
                );
                assert_eq!((ret, w.len()), (0, 1));

                let (ret, w) = parse_word_array_reply(
                    &s.handle_request_packet(&t, &build_info_req(MIG_THREAD_INFO, thp, rp, 11, 5)),
                );
                assert_eq!((ret, w.as_slice()), (0, [63, 31, 10, 0, 0].as_slice()));

                let mut hsp = Vec::with_capacity(44);
                MachMsgHeaderWire {
                    msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
                    msgh_size: 40,
                    msgh_remote_port: hp,
                    msgh_local_port: rp,
                    msgh_voucher_port: 0,
                    msgh_id: MIG_HOST_GET_SPECIAL_PORT,
                }
                .encode(&mut hsp);
                hsp.extend_from_slice(&NDR_RECORD_X86_64);
                hsp.extend_from_slice(&0u32.to_le_bytes());
                hsp.extend_from_slice(&(TASK_BOOTSTRAP_PORT as u32).to_le_bytes());
                let rep = s.handle_request_packet(&t, &hsp);
                assert_eq!(i32::from_le_bytes(rep[20..24].try_into().unwrap()), MIG_HOST_GET_SPECIAL_PORT + 100);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let _ = host_port_child;
}
