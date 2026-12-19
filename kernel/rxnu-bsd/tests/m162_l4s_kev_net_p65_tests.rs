//! Stage M162 (`v31.2.0`, Phase XXXIII) — External Host Integration Tests for Darwin `L4S`
//! Dual-Queue Coupled AQM (RFC 9330 / RFC 9331 `DualQ Coupled AQM` `ECT(1)` `1 ms` Shallow
//! Sojourn Threshold & `AccECN` `CEP` Counter), `PF_SYSTEM` `SYSPROTO_EVENT`
//! (`KEV_NETWORK_CLASS = 1` Kernel Network Event Bus `/dev/l4skev`), `L4sDualQPacketWire`
//! (`32B`) & `KevNetEventWire` (`24B`) Codecs, and `sysctl [1, 243]` (`kern.l4s_kev_net_summary`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).

use std::sync::Arc;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::l4s_kev_net::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m162_06_kev_network_64_event_fifo_ring_drop_oldest_wraparound() {
    let sub = L4sKevNetSubsystem::new();
    let total = (KEV_NETWORK_RING_CAPACITY + 5) as u32;

    for unit in 0..total {
        let depth = sub
            .post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, unit)
            .unwrap();
        assert!(depth <= KEV_NETWORK_RING_CAPACITY);
    }
    assert_eq!(sub.queued_kev_events_count(), KEV_NETWORK_RING_CAPACITY);
    assert_eq!(sub.kev_events_posted_count(), u64::from(total));

    for expected_unit in 5..total {
        assert_eq!(
            sub.dequeue_kev_network_event_raw(),
            Some((KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, expected_unit))
        );
    }
    assert_eq!(sub.dequeue_kev_network_event_raw(), None);
    assert_eq!(sub.kev_events_delivered_count(), KEV_NETWORK_RING_CAPACITY as u64);
}

#[test]
fn test_m162_07_ioctl_dev_l4skev_dualq_eval_and_fault_handling() {
    let sub = L4sKevNetSubsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(16270, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc, 0x4E00_0000, 4096);

    for cmd in [L4S_IOC_EVAL_DUALQ, L4S_IOC_KEV_EVENT] {
        assert_eq!(sub.ioctl_dev_l4skev(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_l4skev(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_EVAL_DUALQ, 0xDEAD_0000, &proc), Err(Errno::Efault));

    // 1) `ECT(1)` `< 1 ms` passes unmarked in L-queue.
    let p_pass = L4sDualQPacketWire::new(0x101, 1280, 500_000, L4S_ECN_ECT1, 0, 0, 0, 0, [0; 8]);
    write_user_slice(&proc, va, &p_pass.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_EVAL_DUALQ, va, &proc), Ok(0));
    let out1 = L4sDualQPacketWire::decode(&read_user_vec(&proc, va, 32)).unwrap();
    assert_eq!(
        (out1.out_queue_sel, out1.out_ecn, out1.out_dropped, out1.out_accecn_cep),
        (DUALQ_QUEUE_L4S, L4S_ECN_ECT1, 0, 0)
    );

    // 2) `ECT(1)` `> 1 ms` marks `CE` in L-queue and advances `out_accecn_cep`.
    let p_mark = L4sDualQPacketWire::new(0x102, 1280, 1_900_000, L4S_ECN_ECT1, 0, 0, 0, 0, [0; 8]);
    write_user_slice(&proc, va + 0x40, &p_mark.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_EVAL_DUALQ, va + 0x40, &proc), Ok(0));
    let out2 = L4sDualQPacketWire::decode(&read_user_vec(&proc, va + 0x40, 32)).unwrap();
    assert_eq!(
        (out2.out_queue_sel, out2.out_ecn, out2.out_dropped, out2.out_accecn_cep),
        (DUALQ_QUEUE_L4S, L4S_ECN_CE, 0, 1)
    );

    // 3) Classic `NOT_ECT` `> 15 ms` sets `out_dropped == 1` in C-queue.
    let p_drop = L4sDualQPacketWire::new(0x103, 1400, 22_000_000, L4S_ECN_NOT_ECT, 0, 0, 0, 0, [0; 8]);
    write_user_slice(&proc, va + 0x80, &p_drop.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_EVAL_DUALQ, va + 0x80, &proc), Ok(0));
    let out3 = L4sDualQPacketWire::decode(&read_user_vec(&proc, va + 0x80, 32)).unwrap();
    assert_eq!(
        (out3.out_queue_sel, out3.out_ecn, out3.out_dropped, out3.out_accecn_cep),
        (DUALQ_QUEUE_CLASSIC, L4S_ECN_NOT_ECT, 1, 1)
    );
}

#[test]
fn test_m162_08_ioctl_dev_l4skev_kev_event_root_gate_post_dequeue_and_eagain() {
    let sub = L4sKevNetSubsystem::new();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(16280, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(16281, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let root_va = map_user_rw(&root_proc, 0x4E10_0000, 4096);
    let user_va = map_user_rw(&user_proc, 0x4E10_0000, 4096);

    // Non-root `KEV_NET_OP_POST_EVENT` returns `Eperm`; empty `KEV_NET_OP_DEQUEUE_EVENT` returns `Eagain`.
    let post1 = KevNetEventWire::new(
        KEV_NET_OP_POST_EVENT,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS,
        KEV_DL_LINK_ON,
        1,
        0,
    );
    write_user_slice(&user_proc, user_va, &post1.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, user_va, &user_proc), Err(Errno::Eperm));

    let deq_req = KevNetEventWire::new(KEV_NET_OP_DEQUEUE_EVENT, 0, 0, 0, 0, 0);
    write_user_slice(&user_proc, user_va + 0x40, &deq_req.encode());
    assert_eq!(
        sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, user_va + 0x40, &user_proc),
        Err(Errno::Eagain)
    );

    // Root posts two events (`out_queued` = 1, 2), and non-root listener dequeues both in FIFO order.
    write_user_slice(&root_proc, root_va, &post1.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, root_va, &root_proc), Ok(0));
    let posted1 = KevNetEventWire::decode(&read_user_vec(&root_proc, root_va, 24)).unwrap();
    assert_eq!(posted1.out_queued, 1);

    let post2 = KevNetEventWire::new(
        KEV_NET_OP_POST_EVENT,
        KEV_NETWORK_CLASS,
        KEV_INET_SUBCLASS,
        KEV_INET_NEW_ADDR,
        4,
        0,
    );
    write_user_slice(&root_proc, root_va + 0x40, &post2.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, root_va + 0x40, &root_proc), Ok(0));
    let posted2 = KevNetEventWire::decode(&read_user_vec(&root_proc, root_va + 0x40, 24)).unwrap();
    assert_eq!(posted2.out_queued, 2);

    write_user_slice(&user_proc, user_va + 0x80, &deq_req.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, user_va + 0x80, &user_proc), Ok(0));
    let d1 = KevNetEventWire::decode(&read_user_vec(&user_proc, user_va + 0x80, 24)).unwrap();
    assert_eq!(
        (d1.kev_class, d1.kev_subclass, d1.event_code, d1.if_unit, d1.out_queued),
        (KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 1, 1)
    );

    write_user_slice(&user_proc, user_va + 0xC0, &deq_req.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, user_va + 0xC0, &user_proc), Ok(0));
    let d2 = KevNetEventWire::decode(&read_user_vec(&user_proc, user_va + 0xC0, 24)).unwrap();
    assert_eq!(
        (d2.kev_class, d2.kev_subclass, d2.event_code, d2.if_unit, d2.out_queued),
        (KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR, 4, 0)
    );

    let bad_op = KevNetEventWire::new(99, KEV_NETWORK_CLASS, 1, 1, 0, 0);
    write_user_slice(&root_proc, root_va + 0x80, &bad_op.encode());
    assert_eq!(sub.ioctl_dev_l4skev(L4S_IOC_KEV_EVENT, root_va + 0x80, &root_proc), Err(Errno::Einval));
}

#[test]
fn test_m162_09_read_at_poll_readiness_on_process_exit_and_format_summary() {
    let sub = L4sKevNetSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "kev_queued=0 l4s_pkts=0 l4s_ce=0 classic_drops=0 kev_posted=0 kev_delivered=0"
    );

    sub.evaluate_dualq_packet_raw(10, 1000, L4S_ECN_ECT1, 500_000).unwrap();
    sub.evaluate_dualq_packet_raw(11, 1000, L4S_ECN_ECT1, 2_000_000).unwrap();
    sub.evaluate_dualq_packet_raw(12, 1000, L4S_ECN_ECT0, 20_000_000).unwrap();
    sub.evaluate_dualq_packet_raw(13, 1000, L4S_ECN_NOT_ECT, 20_000_000).unwrap();
    sub.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0).unwrap();
    sub.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR, 1).unwrap();
    assert!(sub.dequeue_kev_network_event_raw().is_some());
    sub.on_process_exit(16290);

    let expected =
        "kev_queued=1 l4s_pkts=2 l4s_ce=1 classic_drops=1 kev_posted=2 kev_delivered=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let expected_line = format!("{expected}\n");
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = [0u8; 128];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 16];
    assert_eq!(sub.read_at(13, &mut slice_buf), Ok(16));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[13..29]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));
}
