//! Stage M162 (`v31.2.0`, Phase XXXIII) — External Host Integration Tests for Darwin `L4S`
//! Dual-Queue Coupled AQM (RFC 9330 / RFC 9331 `DualQ Coupled AQM` `ECT(1)` `1 ms` Shallow
//! Sojourn Threshold & `AccECN` `CEP` Counter), `PF_SYSTEM` `SYSPROTO_EVENT`
//! (`KEV_NETWORK_CLASS = 1` Kernel Network Event Bus `/dev/l4skev`), `L4sDualQPacketWire`
//! (`32B`) & `KevNetEventWire` (`24B`) Codecs, and `sysctl [1, 243]` (`kern.l4s_kev_net_summary`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::l4s_kev_net::*;

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m162_01_l4s_kev_net_constants_and_ioctl_codes() {
    assert_eq!(DEV_L4SKEV_PATH, "/dev/l4skev");
    assert_eq!(KERN_L4S_KEV_NET_SUMMARY_OID, 243);
    assert_eq!((L4S_SHALLOW_THRESHOLD_NS, L4S_TARGET_SOJOURN_NS), (1_000_000, 1_000_000));
    assert_eq!((CLASSIC_TARGET_THRESHOLD_NS, CLASSIC_TARGET_SOJOURN_NS), (15_000_000, 15_000_000));
    assert_eq!(
        (L4S_ECN_NOT_ECT, L4S_ECN_ECT1, L4S_ECN_ECT0, L4S_ECN_CE, L4S_ECN_MASK),
        (0b00, 0b01, 0b10, 0b11, 0b11)
    );
    assert_eq!((DUALQ_QUEUE_CLASSIC, DUALQ_QUEUE_L4S), (1, 2));
    assert_eq!((PF_SYSTEM_DARWIN, SYSPROTO_EVENT_DARWIN, KEV_NETWORK_CLASS), (32, 1, 1));
    assert_eq!(
        (KEV_INET_SUBCLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, KEV_INET_NEW_ADDR),
        (1, 2, 13, 1)
    );
    assert_eq!(KEV_NETWORK_RING_CAPACITY, 64);
    assert_eq!((KEV_NET_OP_POST_EVENT, KEV_NET_OP_DEQUEUE_EVENT), (1, 2));
    assert_eq!((L4S_DUALQ_PACKET_WIRE_LEN, KEV_NET_EVENT_WIRE_LEN), (32, 24));
    assert_eq!((L4S_IOC_EVAL_DUALQ, L4S_IOC_KEV_EVENT), (0xC020_4E01, 0xC018_4E02));
}

#[test]
fn test_m162_02_l4s_dualq_packet_32b_and_kev_net_event_24b_wire_codecs() {
    assert_eq!((L4sDualQPacketWire::SIZE, core::mem::size_of::<L4sDualQPacketWire>()), (32, 32));
    assert_eq!((KevNetEventWire::SIZE, core::mem::size_of::<KevNetEventWire>()), (24, 24));

    let pad = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let pkt = L4sDualQPacketWire::new(
        0x1620_F104,
        1420,
        1_250_000,
        L4S_ECN_ECT1,
        DUALQ_QUEUE_L4S,
        L4S_ECN_CE,
        0,
        7,
        pad,
    );
    let pkt_raw = pkt.encode();
    assert_eq!(pkt_raw.len(), 32);
    assert_eq!(&pkt_raw[0..4], &0x1620_F104u32.to_le_bytes());
    assert_eq!(&pkt_raw[4..8], &1420u32.to_le_bytes());
    assert_eq!(&pkt_raw[8..16], &1_250_000u64.to_le_bytes());
    assert_eq!(
        (pkt_raw[16], pkt_raw[17], pkt_raw[18], pkt_raw[19]),
        (L4S_ECN_ECT1, DUALQ_QUEUE_L4S, L4S_ECN_CE, 0)
    );
    assert_eq!(&pkt_raw[20..24], &7u32.to_le_bytes());
    assert_eq!(&pkt_raw[24..32], &pad);
    assert_eq!(L4sDualQPacketWire::decode(&pkt_raw), Some(pkt));
    assert_eq!(
        L4sDualQPacketWire::decode(&L4sDualQPacketWire::default().encode()),
        Some(L4sDualQPacketWire::default())
    );
    assert_eq!(
        (L4sDualQPacketWire::decode(&pkt_raw[..31]), L4sDualQPacketWire::decode(&[])),
        (None, None)
    );

    let kev = KevNetEventWire::new(
        KEV_NET_OP_POST_EVENT,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS,
        KEV_DL_LINK_ON,
        2,
        5,
    );
    let kev_raw = kev.encode();
    assert_eq!(kev_raw.len(), 24);
    assert_eq!(&kev_raw[0..4], &KEV_NET_OP_POST_EVENT.to_le_bytes());
    assert_eq!(&kev_raw[4..8], &KEV_NETWORK_CLASS.to_le_bytes());
    assert_eq!(&kev_raw[8..12], &KEV_DL_SUBCLASS.to_le_bytes());
    assert_eq!(&kev_raw[12..16], &KEV_DL_LINK_ON.to_le_bytes());
    assert_eq!(&kev_raw[16..20], &2u32.to_le_bytes());
    assert_eq!(&kev_raw[20..24], &5u32.to_le_bytes());
    assert_eq!(KevNetEventWire::decode(&kev_raw), Some(kev));
    assert_eq!(
        KevNetEventWire::decode(&KevNetEventWire::default().encode()),
        Some(KevNetEventWire::default())
    );
    assert_eq!(
        (KevNetEventWire::decode(&kev_raw[..23]), KevNetEventWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m162_03_evaluate_dualq_l4s_lqueue_ect1_shallow_1ms_pass_vs_ce_mark_and_accecn() {
    let sub = L4sKevNetSubsystem::new();

    // Zero packet length or out-of-range ECN codepoints reject with `Einval`.
    assert_eq!(sub.evaluate_dualq_packet_raw(1, 0, L4S_ECN_ECT1, 500_000), Err(Errno::Einval));
    assert_eq!(sub.evaluate_dualq_packet_raw(1, 512, 4, 500_000), Err(Errno::Einval));
    assert_eq!(sub.evaluate_dualq_packet_raw(1, 512, 0xFF, 500_000), Err(Errno::Einval));
    assert_eq!(sub.l4s_packets_count(), 0);

    // `ECT(1)` below (`400 us`) and at exact `1 ms` shallow threshold passes unmarked in L-queue.
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xA001, 1200, L4S_ECN_ECT1, 400_000),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_ECT1, false, 0))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xA001, 1200, L4S_ECN_ECT1, L4S_SHALLOW_THRESHOLD_NS),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_ECT1, false, 0))
    );
    assert_eq!((sub.l4s_packets_count(), sub.l4s_ce_marks_count(), sub.accecn_cep_count()), (2, 0, 0));

    // `ECT(1)` exceeding `1 ms` (`1_000_001 ns` and `2_400_000 ns`) marks `CE` (`0b11`) and increments `l4s_ce_marks_count()` & `AccECN` CEP.
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xA002, 1360, L4S_ECN_ECT1, L4S_SHALLOW_THRESHOLD_NS + 1),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_CE, false, 1))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xA003, 980, L4S_ECN_ECT1, 2_400_000),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_CE, false, 2))
    );
    // Pre-marked `CE` packet also enters L-queue and preserves `CE`.
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xA004, 640, L4S_ECN_CE, 300_000),
        Ok((DUALQ_QUEUE_L4S, L4S_ECN_CE, false, 2))
    );
    assert_eq!(sub.last_evaluated_flow(), (0xA004, 640));
    assert_eq!((sub.l4s_packets_count(), sub.l4s_ce_marks_count(), sub.accecn_cep_count()), (5, 2, 2));
}

#[test]
fn test_m162_04_evaluate_dualq_classic_cqueue_ect0_ce_mark_and_not_ect_drop_above_15ms() {
    let sub = L4sKevNetSubsystem::new();

    // Classic `ECT(0)` at `<= 15 ms` passes unmarked in C-queue; `> 15 ms` marks `CE` without dropping.
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB001, 1500, L4S_ECN_ECT0, 8_000_000),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_ECT0, false, 0))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB001, 1500, L4S_ECN_ECT0, CLASSIC_TARGET_THRESHOLD_NS),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_ECT0, false, 0))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB001, 1500, L4S_ECN_ECT0, CLASSIC_TARGET_THRESHOLD_NS + 1),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_CE, false, 0))
    );
    assert_eq!(sub.classic_ce_marks_count(), 1);
    assert_eq!(sub.classic_drops_count(), 0);

    // Classic `NOT_ECT` at `<= 15 ms` passes; `> 15 ms` drops and increments `classic_drops_count()`.
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB002, 1500, L4S_ECN_NOT_ECT, CLASSIC_TARGET_THRESHOLD_NS),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_NOT_ECT, false, 0))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB002, 1500, L4S_ECN_NOT_ECT, CLASSIC_TARGET_THRESHOLD_NS + 1),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_NOT_ECT, true, 0))
    );
    assert_eq!(
        sub.evaluate_dualq_packet_raw(0xB003, 1500, L4S_ECN_NOT_ECT, 30_000_000),
        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_NOT_ECT, true, 0))
    );
    assert_eq!(
        (
            sub.classic_packets_count(),
            sub.classic_ce_marks_count(),
            sub.classic_drops_count(),
            sub.l4s_ce_marks_count(),
        ),
        (6, 1, 2, 0)
    );
}

#[test]
fn test_m162_05_post_and_dequeue_kev_network_event_raw_root_gate_and_validation() {
    let sub = L4sKevNetSubsystem::new();
    assert_eq!(sub.dequeue_kev_network_event_raw(), None);

    // Non-root event injection fails with `Eperm`.
    assert_eq!(
        sub.post_kev_network_event_raw(NON_ROOT_EUID, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0),
        Err(Errno::Eperm)
    );

    // Invalid `kev_class` or zero `event_code` fails with `Einval`.
    assert_eq!(sub.post_kev_network_event_raw(0, 0, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0), Err(Errno::Einval));
    assert_eq!(sub.post_kev_network_event_raw(0, 9, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0), Err(Errno::Einval));
    assert_eq!(sub.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, 0, 0), Err(Errno::Einval));
    assert_eq!((sub.queued_kev_events_count(), sub.kev_events_posted_count()), (0, 0));

    // Root posts two `KEV_NETWORK_CLASS` events and dequeues them in FIFO order.
    assert_eq!(
        sub.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0),
        Ok(1)
    );
    assert_eq!(
        sub.post_kev_network_event_raw(0, KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR, 3),
        Ok(2)
    );
    assert_eq!(sub.queued_kev_events_count(), 2);

    assert_eq!(
        sub.dequeue_kev_network_event_raw(),
        Some((KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, 0))
    );
    assert_eq!(
        sub.dequeue_kev_network_event_raw(),
        Some((KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR, 3))
    );
    assert_eq!(sub.dequeue_kev_network_event_raw(), None);
    assert_eq!(
        (sub.queued_kev_events_count(), sub.kev_events_posted_count(), sub.kev_events_delivered_count()),
        (0, 2, 2)
    );
}
