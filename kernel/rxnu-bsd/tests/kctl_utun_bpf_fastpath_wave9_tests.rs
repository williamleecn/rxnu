//! Wave 9 Track 5 — External Host Integration Tests for `KctlUtunSubsystem` &
//! `BpfFilterSubsystem` Sharded / Lock-Free Zero-Active Fast-Paths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::bpf_filter::{
    BpfFilterSubsystem, BpfInsnWire, BPF_JMP_JEQ_K, BPF_LD_H_ABS, BPF_RET_K, BPF_SLOT_SHARD_ALIGN,
    DLT_EN10MB, MAX_BPF_SLOTS,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kctl_utun::{KctlUtunSubsystem, UTUN_AF_INET_HDR};

fn build_utun_l3_frame(af_be: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&af_be.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x16, 0x3E, 0x11, 0x22, 0x33]);
    pkt.extend_from_slice(&[0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]);
    pkt.extend_from_slice(&ethertype.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn eth_ipv4_filter(snaplen: u32) -> [BpfInsnWire; 4] {
    [
        BpfInsnWire::stmt(BPF_LD_H_ABS, 12),
        BpfInsnWire::jump(BPF_JMP_JEQ_K, 0x0800, 0, 1),
        BpfInsnWire::stmt(BPF_RET_K, snaplen),
        BpfInsnWire::stmt(BPF_RET_K, 0),
    ]
}

#[test]
fn test_wave9_t5_bpf_slot_shard_64b_alignment() {
    assert_eq!(BPF_SLOT_SHARD_ALIGN, 64);
    assert!(BPF_SLOT_SHARD_ALIGN.is_power_of_two());

    let sub = BpfFilterSubsystem::new();
    let addrs = sub.slot_shard_addrs();
    assert_eq!(addrs.len(), MAX_BPF_SLOTS);
    for (idx, addr) in addrs.iter().enumerate() {
        assert_eq!(
            addr % 64,
            0,
            "BPF slot shard {idx} at 0x{addr:x} is not 64-byte aligned"
        );
    }
    for pair in addrs.windows(2) {
        let stride = pair[1] - pair[0];
        assert!(stride >= 64, "BPF slot shard stride {stride} < 64 bytes");
        assert_eq!(stride % 64, 0, "BPF slot shard stride {stride} not multiple of 64");
    }
}

#[test]
fn test_wave9_t5_kctl_utun_active_sessions_zero_n_zero_transitions() {
    let sub = KctlUtunSubsystem::new();
    assert_eq!(sub.active_utuns_count(), 0);
    assert!(!sub.has_utun_session(100, 1));
    assert!(!sub.disconnect_session_by_key(100, 1));
    assert_eq!(sub.get_utun_flags_raw(100, 1), Err(Errno::Einval));
    assert_eq!(sub.set_utun_flags_raw(100, 1, 0), Err(Errno::Einval));
    assert_eq!(sub.get_utun_ifname_raw(100, 1), Err(Errno::Einval));
    assert_eq!(sub.set_utun_ext_ifdata_stats_raw(100, 1, true), Err(Errno::Einval));
    assert_eq!(sub.get_utun_ext_ifdata_stats_raw(100, 1), Err(Errno::Einval));

    // Error precedence preserved on zero-active fast path.
    let short_frame = [0u8; 2];
    let bad_af_frame = build_utun_l3_frame(99, &[1, 2, 3, 4]);
    let v4_frame = build_utun_l3_frame(UTUN_AF_INET_HDR, &[0x45; 20]);
    assert_eq!(sub.inject_utun_packet_raw(100, 1, &short_frame), Err(Errno::Einval));
    assert_eq!(sub.inject_utun_packet_raw(100, 1, &bad_af_frame), Err(Errno::Eafnosupport));
    assert_eq!(sub.inject_utun_packet_raw(100, 1, &v4_frame), Err(Errno::Enotconn));
    let mut rx = [0u8; 64];
    assert_eq!(sub.dequeue_utun_packet_raw(100, 1, &mut rx), Err(Errno::Enotconn));
    sub.on_process_exit(100);
    assert_eq!(sub.active_utuns_count(), 0);

    // Transition 0 -> 3 -> 2 -> 0 via connect, disconnect, and on_process_exit.
    sub.connect_utun_session_raw(0, 100, 1, 0).unwrap();
    sub.connect_utun_session_raw(0, 100, 2, 0).unwrap();
    sub.connect_utun_session_raw(0, 200, 3, 0).unwrap();
    assert_eq!(sub.active_utuns_count(), 3);

    // Unrelated close/exit must not alter active count.
    assert!(!sub.disconnect_session_by_key(999, 999));
    sub.on_process_exit(999);
    assert_eq!(sub.active_utuns_count(), 3);

    assert!(sub.disconnect_session_by_key(200, 3));
    assert!(!sub.disconnect_session_by_key(200, 3));
    assert_eq!(sub.active_utuns_count(), 2);

    sub.on_process_exit(100);
    assert_eq!(sub.active_utuns_count(), 0);
    assert!(!sub.has_utun_session(100, 1));
    assert!(!sub.has_utun_session(100, 2));
}

#[test]
fn test_wave9_t5_bpf_active_open_slots_zero_n_zero_transitions() {
    let sub = BpfFilterSubsystem::new();
    let pkt = build_eth_frame(0x0800, &[0x45; 20]);
    let mut dst = [0u8; 128];

    assert_eq!(sub.open_slots_count(), 0);
    assert!(!sub.is_slot_open(0));
    assert_eq!(sub.poll_readiness(0), (0, false));
    assert_eq!(sub.slot_stats_raw(0), Err(Errno::Ebadf));
    assert_eq!(sub.inject_or_tap_packet_raw(0, &pkt), Err(Errno::Ebadf));
    assert_eq!(sub.read_captured_bytes(0, &mut dst), Err(Errno::Ebadf));
    assert_eq!(sub.bind_interface_raw(0, "en0"), Err(Errno::Ebadf));
    assert_eq!(sub.install_filter_raw(0, &eth_ipv4_filter(65_535)), Err(Errno::Ebadf));
    assert_eq!(sub.set_immediate_raw(0, true), Err(Errno::Ebadf));
    assert_eq!(sub.set_fildrop_raw(0, 0), Err(Errno::Ebadf));
    sub.close_slot_raw(0);
    sub.on_process_exit(500);
    assert_eq!(sub.open_slots_count(), 0);

    // Transition 0 -> 4 -> 3 -> 1 -> 0 across open, double-close, and process exit.
    sub.open_slot_for_pid_raw(0, 500, 0).unwrap();
    sub.open_slot_for_pid_raw(0, 500, 1).unwrap();
    sub.open_slot_for_pid_raw(0, 600, 2).unwrap();
    sub.open_slot_for_pid_raw(0, 700, 3).unwrap();
    assert_eq!(sub.open_slots_count(), 4);

    // Re-opening an already open slot returns Ebusy without bumping active count.
    assert_eq!(sub.open_slot_for_pid_raw(0, 500, 0), Err(Errno::Ebusy));
    assert_eq!(sub.open_slots_count(), 4);

    // Double close decrements only once.
    sub.close_slot_raw(2);
    sub.close_slot_raw(2);
    assert_eq!(sub.open_slots_count(), 3);

    // Process exit reclaims only matching PID's slots.
    sub.on_process_exit(500);
    assert_eq!(sub.open_slots_count(), 1);
    assert!(!sub.is_slot_open(0));
    assert!(!sub.is_slot_open(1));
    assert!(sub.is_slot_open(3));

    // Unrelated exit leaves remaining slot open.
    sub.on_process_exit(999);
    assert_eq!(sub.open_slots_count(), 1);

    sub.on_process_exit(700);
    assert_eq!(sub.open_slots_count(), 0);
    assert_eq!(sub.poll_readiness(3), (0, false));
}

#[test]
fn test_wave9_t5_concurrent_8_thread_utun_and_bpf_stress() {
    let utun = Arc::new(KctlUtunSubsystem::new());
    let bpf = Arc::new(BpfFilterSubsystem::new());
    let barrier = Arc::new(Barrier::new(8));

    // Pre-open 1 active utun session and 4 active BPF slots.
    utun.connect_utun_session_raw(0, 42, 1000, 1).unwrap();
    for slot_id in 0..MAX_BPF_SLOTS {
        bpf.open_slot_for_pid_raw(0, 100 + slot_id as u32, slot_id).unwrap();
        assert_eq!(bpf.bind_interface_raw(slot_id, "en0"), Ok(DLT_EN10MB));
        bpf.install_filter_raw(slot_id, &eth_ipv4_filter(64)).unwrap();
    }

    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let utun = Arc::clone(&utun);
        let bpf = Arc::clone(&bpf);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            if tid < 4 {
                // Threads 0..4 each hammer their own cache-line-aligned /dev/bpf{tid} shard.
                let slot_id = tid;
                let pkt = build_eth_frame(0x0800, &[tid as u8; 20]);
                let mut rx = [0u8; 256];
                for _ in 0..200 {
                    assert_eq!(bpf.inject_or_tap_packet_raw(slot_id, &pkt), Ok(pkt.len()));
                    let _ = bpf.read_captured_bytes(slot_id, &mut rx);
                    let _ = bpf.poll_readiness(slot_id);
                }
            } else {
                // Threads 4..8 hammer unrelated socket closes & exits alongside active utun session.
                let pid = 2000 + tid as u32;
                let v4_frame = build_utun_l3_frame(UTUN_AF_INET_HDR, &[0x45; 20]);
                for i in 0..200u64 {
                    assert!(!utun.disconnect_session_by_key(pid, i));
                    assert!(!utun.has_utun_session(pid, i));
                    utun.on_process_exit(pid);
                    bpf.on_process_exit(pid);
                    if i % 20 == 0 {
                        let _ = utun.inject_utun_packet_raw(42, 1000, &v4_frame);
                        let mut rx = [0u8; 64];
                        let _ = utun.dequeue_utun_packet_raw(42, 1000, &mut rx);
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(utun.active_utuns_count(), 1);
    assert_eq!(bpf.open_slots_count(), MAX_BPF_SLOTS);
    assert_eq!(bpf.packets_seen_count(), 4 * 200);
    assert_eq!(bpf.packets_matched_count(), 4 * 200);

    utun.on_process_exit(42);
    for slot_id in 0..MAX_BPF_SLOTS {
        bpf.close_slot_raw(slot_id);
    }
    assert_eq!(utun.active_utuns_count(), 0);
    assert_eq!(bpf.open_slots_count(), 0);
}
