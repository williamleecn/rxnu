//! Wave 8 Track 7: Lock-free disabled `PfFirewall` bypass (`AtomicBool` + `IrqRwLock`)
//! and `NetStack` atomic pending-TX shadow-counter fast-path tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rxnu_net::{
    NetStack, PfFirewall, PfRule, AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP, PF_DROP, PF_IN,
    PF_INOUT, PF_OUT, PF_PASS, PFRULE_QUICK, PF_STATE_NONE, PF_STATE_NORMAL, PF_STATUS_OFF_RUNNING,
    PF_STATUS_OFF_STATES, PF_STATE_WIRE_SIZE,
};

fn make_rule(action: u8, dir: u8, af: u8, proto: u8, dport: u16, keep_state: u8, flags: u8) -> PfRule {
    PfRule {
        action,
        direction: dir,
        af,
        proto,
        keep_state,
        src_prefix_len: 0,
        dst_prefix_len: 0,
        flags,
        src_port_lo: 0,
        src_port_hi: 0,
        dst_port_lo: dport,
        dst_port_hi: dport,
        src_addr: [0u8; 16],
        dst_addr: [0u8; 16],
        ifname: [0u8; 16],
        evaluations: 0,
        packets: 0,
        bytes: 0,
    }
}

#[test]
fn pf_disabled_lock_free_bypass_and_toggle() {
    let pf = PfFirewall::new();
    assert!(!pf.is_running());
    assert!(!pf.is_enabled());

    for _ in 0..1024 {
        assert_eq!(
            pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [10, 0, 2, 15], 12345, [1, 1, 1, 1], 443, 64, 1),
            PF_PASS
        );
        assert_eq!(
            pf.evaluate_ipv6(PF_OUT, b"en0", IPPROTO_UDP, [0; 16], 5353, [0; 16], 53, 96, 2),
            PF_PASS
        );
    }
    assert_eq!(pf.packet_counters(), (0, 0, 0));

    assert!(pf.start(100));
    assert!(pf.is_running());
    assert!(pf.is_enabled());
    assert!(!pf.start(101));

    let ticket = pf.begin_rules_transaction();
    pf.add_staged_rule(ticket, make_rule(PF_DROP, PF_IN, AF_INET, IPPROTO_TCP, 22, PF_STATE_NONE, PFRULE_QUICK))
        .unwrap();
    assert_eq!(pf.commit_rules_transaction(ticket).unwrap(), 1);
    assert_eq!(
        pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [10, 0, 2, 15], 50000, [10, 0, 2, 2], 22, 60, 10),
        PF_DROP
    );
    assert_eq!(pf.packet_counters(), (1, 0, 1));

    assert!(pf.stop());
    assert!(!pf.is_running());
    assert!(!pf.is_enabled());
    assert_eq!(
        pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [10, 0, 2, 15], 50000, [10, 0, 2, 2], 22, 60, 11),
        PF_PASS
    );
    assert_eq!(pf.packet_counters(), (1, 0, 1));
    assert!(!pf.stop());
}

#[test]
fn pf_stateless_8thread_concurrent_rwlock_evaluation() {
    let pf = Arc::new(PfFirewall::new());
    let ticket = pf.begin_rules_transaction();
    pf.add_staged_rule(ticket, make_rule(PF_DROP, PF_INOUT, AF_INET, IPPROTO_TCP, 8080, PF_STATE_NONE, PFRULE_QUICK))
        .unwrap();
    pf.add_staged_rule(ticket, make_rule(PF_PASS, PF_INOUT, AF_INET, IPPROTO_TCP, 443, PF_STATE_NONE, PFRULE_QUICK))
        .unwrap();
    pf.add_staged_rule(ticket, make_rule(PF_DROP, PF_INOUT, AF_INET6, IPPROTO_UDP, 5353, PF_STATE_NONE, PFRULE_QUICK))
        .unwrap();
    assert_eq!(pf.commit_rules_transaction(ticket).unwrap(), 3);
    assert_eq!(pf.get_active_rules_meta(), (ticket, 3));
    assert!(pf.get_active_rule(1).is_some());
    assert!(pf.start(42));

    let threads = 8usize;
    let iters = 500usize;
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let pf = Arc::clone(&pf);
        handles.push(thread::spawn(move || {
            let mut passed = 0u64;
            let mut dropped = 0u64;
            for i in 0..iters {
                let sport = 10000 + ((t * iters + i) % 50000) as u16;
                if pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [10, 0, 2, 10], sport, [10, 0, 2, 1], 443, 128, i as u64) == PF_PASS {
                    passed += 1;
                } else {
                    dropped += 1;
                }
                if pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [10, 0, 2, 10], sport, [10, 0, 2, 1], 8080, 64, i as u64) == PF_DROP {
                    dropped += 1;
                } else {
                    passed += 1;
                }
                if pf.evaluate_ipv6(PF_OUT, b"en0", IPPROTO_UDP, [0; 16], sport, [0; 16], 5353, 80, i as u64) == PF_DROP {
                    dropped += 1;
                } else {
                    passed += 1;
                }
            }
            (passed, dropped)
        }));
    }

    let mut total_pass = 0u64;
    let mut total_drop = 0u64;
    for h in handles {
        let (p, d) = h.join().unwrap();
        total_pass += p;
        total_drop += d;
    }

    let expected = (threads * iters) as u64;
    assert_eq!(total_pass, expected);
    assert_eq!(total_drop, expected * 2);
    assert_eq!(pf.packet_counters(), (expected * 3, expected, expected * 2));

    let status = pf.encode_pf_status();
    assert_eq!(u32::from_le_bytes(status[PF_STATUS_OFF_RUNNING..PF_STATUS_OFF_RUNNING + 4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(status[PF_STATUS_OFF_STATES..PF_STATUS_OFF_STATES + 4].try_into().unwrap()), 0);
    let summary = pf.format_summary();
    assert!(summary.contains(&format!("v4_pass={expected} v4_drop={expected}")));
    assert!(summary.contains(&format!("v6_pass=0 v6_drop={expected}")));

    pf.clear_status_counters();
    assert_eq!(pf.packet_counters(), (0, 0, 0));
}

#[test]
fn pf_stateful_flow_tracking_and_clear_states() {
    let pf = PfFirewall::new();
    let ticket = pf.begin_rules_transaction();
    pf.add_staged_rule(ticket, make_rule(PF_PASS, PF_OUT, AF_INET, IPPROTO_TCP, 443, PF_STATE_NORMAL, PFRULE_QUICK))
        .unwrap();
    pf.add_staged_rule(ticket, make_rule(PF_DROP, PF_IN, AF_INET, IPPROTO_TCP, 0, PF_STATE_NONE, PFRULE_QUICK))
        .unwrap();
    assert_eq!(pf.commit_rules_transaction(ticket).unwrap(), 2);
    assert!(pf.start(1000));

    // Unsolicited inbound is dropped.
    assert_eq!(
        pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [1, 1, 1, 1], 443, [10, 0, 2, 15], 50000, 60, 1),
        PF_DROP
    );
    // Outbound creates state; reply inbound now passes.
    assert_eq!(
        pf.evaluate_ipv4(PF_OUT, b"en0", IPPROTO_TCP, [10, 0, 2, 15], 50000, [1, 1, 1, 1], 443, 60, 2),
        PF_PASS
    );
    assert_eq!(
        pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [1, 1, 1, 1], 443, [10, 0, 2, 15], 50000, 120, 3),
        PF_PASS
    );
    assert_eq!(pf.snapshot_states_wire().len(), PF_STATE_WIRE_SIZE);
    assert_eq!(pf.clear_states(), 1);
    assert_eq!(pf.snapshot_states_wire().len(), 0);
    assert_eq!(
        pf.evaluate_ipv4(PF_IN, b"en0", IPPROTO_TCP, [1, 1, 1, 1], 443, [10, 0, 2, 15], 50000, 60, 4),
        PF_DROP
    );
}

#[test]
fn net_stack_lock_free_tx_fastpath_and_8thread_concurrency() {
    let stack = Arc::new(NetStack::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], [10, 0, 2, 15]));
    assert!(!stack.has_pending_tx_frames());
    assert_eq!(stack.pending_tx_frame_count(), 0);
    assert!(stack.drain_nic_tx_frames().is_empty());

    stack.queue_arp_request([10, 0, 2, 2]);
    assert!(stack.has_pending_tx_frames());
    assert_eq!(stack.pending_tx_frame_count(), 1);
    let drained = stack.drain_nic_tx_frames();
    assert_eq!(drained.len(), 1);
    assert!(!stack.has_pending_tx_frames());
    assert_eq!(stack.pending_tx_frame_count(), 0);

    let producers = 4usize;
    let consumers = 4usize;
    let per_producer = 250usize;
    let total_expected = producers * per_producer;
    let done_producers = Arc::new(AtomicUsize::new(0));
    let total_drained = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(producers + consumers);

    for p in 0..producers {
        let stack = Arc::clone(&stack);
        let done_producers = Arc::clone(&done_producers);
        handles.push(thread::spawn(move || {
            for i in 0..per_producer {
                stack.queue_arp_request([10, 0, 2, ((p * 31 + i) % 250 + 1) as u8]);
            }
            done_producers.fetch_add(1, Ordering::Release);
        }));
    }

    for _ in 0..consumers {
        let stack = Arc::clone(&stack);
        let done_producers = Arc::clone(&done_producers);
        let total_drained = Arc::clone(&total_drained);
        handles.push(thread::spawn(move || {
            loop {
                if stack.has_pending_tx_frames() {
                    let batch = stack.drain_nic_tx_frames();
                    if !batch.is_empty() {
                        total_drained.fetch_add(batch.len(), Ordering::Relaxed);
                    }
                } else if done_producers.load(Ordering::Acquire) == producers {
                    // Final drain after producers finish.
                    let batch = stack.drain_nic_tx_frames();
                    if !batch.is_empty() {
                        total_drained.fetch_add(batch.len(), Ordering::Relaxed);
                    }
                    break;
                } else {
                    thread::yield_now();
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let final_batch = stack.drain_nic_tx_frames();
    let drained_count = total_drained.load(Ordering::Relaxed) + final_batch.len();
    assert_eq!(drained_count, total_expected);
    assert!(!stack.has_pending_tx_frames());
    assert_eq!(stack.pending_tx_frame_count(), 0);
}
