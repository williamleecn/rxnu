#![forbid(unsafe_code)]

use rxnu_net::skywalk_rule_pktq_llc_mcast_darwin25::*;

#[test]
fn traffic_rule_inet_validate_create_and_duplicate_reject() {
    let mut table = InetTrafficRuleTable::new();
    let td = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER
            | IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO
            | IFNET_TRAFFIC_DESCRIPTOR_INET_RPORT,
        6,
        [0; 4],
        [0; 4],
        0,
        443,
    );
    let action = TrafficRuleAction::steer(42, 3, 2);

    assert_eq!(
        table.create("", "curl", 0, 10, td, action),
        Err(TrafficRuleError::InvalidIfName)
    );
    let bad_dir = InetTrafficDescriptor { flags: 0, ..td };
    assert_eq!(
        table.create("en0", "curl", 0, 10, bad_dir, action),
        Err(TrafficRuleError::InvalidDirection)
    );

    let uuid = table
        .create("en0", "curl", 0, 10, td, action)
        .expect("create rule");
    assert_eq!(table.get_count("en0"), 1);
    assert_eq!(
        table.create("en0", "curl", 0, 10, td, action),
        Err(TrafficRuleError::DuplicateRule)
    );
    assert_eq!(table.find_by_uuid(&uuid).unwrap().action.qset_id, 42);
    let notifs = table.drain_notifications();
    assert_eq!(notifs, vec![(uuid, NTR_NOTIFY_FLAG_ADD)]);
}

#[test]
fn traffic_rule_classify_priority_and_specificity_tiebreak() {
    let mut table = InetTrafficRuleTable::new();
    let broad = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER | IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO,
        6,
        [0; 4],
        [0; 4],
        0,
        0,
    );
    let narrow = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER
            | IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO
            | IFNET_TRAFFIC_DESCRIPTOR_INET_RPORT,
        6,
        [0; 4],
        [0; 4],
        0,
        443,
    );
    let higher_prio = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER | IFNET_TRAFFIC_DESCRIPTOR_INET_LPORT,
        6,
        [0; 4],
        [0; 4],
        8080,
        0,
    );
    table
        .create("en0", "broad", 0, 10, broad, TrafficRuleAction::steer(1, 0, 0))
        .unwrap();
    table
        .create("en0", "narrow", 0, 10, narrow, TrafficRuleAction::steer(2, 1, 1))
        .unwrap();
    table
        .create(
            "en0",
            "prio",
            0,
            20,
            higher_prio,
            TrafficRuleAction::steer(3, 2, 3),
        )
        .unwrap();

    let pkt1 = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        0x3F,
        6,
        [10, 0, 0, 1],
        [93, 184, 216, 34],
        1234,
        443,
    );
    assert_eq!(table.classify("en0", &pkt1).unwrap().action.qset_id, 2);

    let pkt2 = InetTrafficDescriptor::ipv4(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_INBOUND,
        0x3F,
        6,
        [10, 0, 0, 1],
        [93, 184, 216, 34],
        8080,
        443,
    );
    assert_eq!(table.classify("en0", &pkt2).unwrap().action.qset_id, 3);
}

#[test]
fn traffic_rule_refcnt_and_persist_release() {
    let mut table = InetTrafficRuleTable::new();
    let td = InetTrafficDescriptor::ipv6(
        IFNET_TRAFFIC_DESCRIPTOR_FLAG_OUTBOUND,
        IFNET_TRAFFIC_DESCRIPTOR_INET_IPVER | IFNET_TRAFFIC_DESCRIPTOR_INET_PROTO,
        17,
        [0; 16],
        [0; 16],
        0,
        0,
    );
    let u_temp = table
        .create("utun0", "app", 0, 5, td, TrafficRuleAction::steer(7, 0, 0))
        .unwrap();
    assert_eq!(table.retain(&u_temp).unwrap(), 2);
    assert!(!table.release(&u_temp).unwrap());
    assert!(table.release(&u_temp).unwrap());
    assert_eq!(table.get_count("utun0"), 0);

    let u_persist = table
        .create(
            "utun0",
            "daemon",
            NTR_FLAG_PERSIST,
            5,
            td,
            TrafficRuleAction::steer(9, 0, 0),
        )
        .unwrap();
    assert!(!table.release(&u_persist).unwrap());
    assert_eq!(table.get_count("utun0"), 1);
}

#[test]
fn nx_pktq_watermarks_drop_tail_and_aqm_drop_head() {
    let mut tail_q = NxPktq::new(2, 100, 60, 20, PktqDropPolicy::DropTail);
    tail_q.enq(PktqPacket::new(1, 0, vec![0u8; 40])).unwrap();
    assert!(!tail_q.is_congested());
    tail_q.enq(PktqPacket::new(2, 0, vec![0u8; 40])).unwrap();
    assert!(tail_q.is_congested());
    assert_eq!(
        tail_q.enq(PktqPacket::new(3, 0, vec![0u8; 10])),
        Err(PktqError::DroppedTail)
    );
    assert_eq!(tail_q.stats().dropped_tail, 1);
    assert_eq!(tail_q.deq().unwrap().id, 1);
    assert_eq!(tail_q.deq().unwrap().id, 2);
    assert!(!tail_q.is_congested());

    let mut aqm_q = NxPktq::new(2, 100, 80, 20, PktqDropPolicy::AqmDropHead);
    aqm_q.enq(PktqPacket::new(10, 0, vec![1u8; 50])).unwrap();
    aqm_q.enq(PktqPacket::new(11, 0, vec![2u8; 50])).unwrap();
    aqm_q.enq(PktqPacket::new(12, 0, vec![3u8; 50])).unwrap();
    assert_eq!(aqm_q.stats().dropped_aqm, 1);
    let batch = aqm_q.deq_batch(4);
    assert_eq!(batch.iter().map(|p| p.id).collect::<Vec<_>>(), vec![11, 12]);
}

#[test]
fn multiclass_pktq_priority_and_purge() {
    let mut mc = MultiClassNxPktq::new(3, 8, 1024, 512, 128, PktqDropPolicy::DropTail);
    mc.enq(PktqPacket::new(1, 0, vec![0u8; 10])).unwrap();
    mc.enq(PktqPacket::new(2, 2, vec![0u8; 10])).unwrap();
    mc.enq(PktqPacket::new(3, 1, vec![0u8; 10])).unwrap();
    let order: Vec<u64> = mc
        .deq_batch_priority(3)
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(order, vec![2, 3, 1]);

    let mut q1 = NxPktq::new(NX_PKTQ_NO_LIMIT, 1024, 512, 128, PktqDropPolicy::DropTail);
    q1.enq(PktqPacket::new(100, 0, vec![0u8; 16])).unwrap();
    assert_eq!(q1.purge(), 1);
    assert!(q1.is_empty());
    assert_eq!(q1.size_bytes(), 0);
}

#[test]
fn llc_and_snap_frame_roundtrip_and_errors() {
    let payload = b"hello-snap";
    let frame = encode_snap_frame([0x00, 0x00, 0x0C], 0x2000, payload);
    assert_eq!(frame[0..3], [LLC_SNAP_LSAP, LLC_SNAP_LSAP, LLC_UI]);
    assert_eq!(frame.len(), LLC_SNAPFRAMELEN + payload.len());
    let (oui, etype, rest) = decode_snap_frame(&frame).unwrap();
    assert_eq!(oui, [0x00, 0x00, 0x0C]);
    assert_eq!(etype, 0x2000);
    assert_eq!(rest, payload);

    let s_hdr = LlcHeader::Supervisory {
        dsap: LLC_8021D_LSAP,
        ssap: LLC_8021D_LSAP,
        control: LLC_RR,
        nr_x2: 0x04,
    };
    let s_buf = encode_llc_frame(&s_hdr, b"x");
    let (decoded_s, s_rest) = decode_llc_frame(&s_buf).unwrap();
    assert_eq!(decoded_s, s_hdr);
    assert_eq!(s_rest, b"x");
    assert_eq!(decode_snap_frame(&s_buf), Err(LlcError::NotSnap));
    assert_eq!(decode_llc_frame(&[0xAA, 0xAA]), Err(LlcError::BufferTooShort));
}

#[test]
fn multicast_list_diff_and_nwk_wq_fifo_dispatch() {
    let m1 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01];
    let m2 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0x02];
    let m3 = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];

    let mut ml = MulticastList::new();
    ml.multicast_list_init();
    let d1 = ml.multicast_list_program(&[m1, m1, m2]);
    assert_eq!(d1.added, vec![m1, m2]);
    assert!(d1.removed.is_empty());
    assert_eq!(ml.ref_count(m1), 2);

    let d2 = ml.multicast_list_program(&[m1, m3]);
    assert_eq!(d2.added, vec![m3]);
    assert_eq!(d2.removed, vec![m2]);
    assert_eq!(ml.ref_count(m1), 1);

    let removed_all = ml.multicast_list_remove();
    assert_eq!(removed_all, vec![m1, m3]);
    assert!(ml.programmed_macs().is_empty());

    let mut wq = NwkWq::new();
    let s1 = wq.enqueue(NwkWqEvent::MulticastSync { if_index: 4 }, 10);
    let s2 = wq.enqueue(
        NwkWqEvent::TrafficRuleNotify {
            uuid: [7u8; 16],
            flags: NTR_NOTIFY_FLAG_ADD,
        },
        11,
    );
    let s3 = wq.enqueue(NwkWqEvent::Custom { tag: 99, arg: 1234 }, 12);
    assert_eq!((s1, s2, s3), (1, 2, 3));

    let mut seen = Vec::new();
    let drained = wq.drain_all_with(|e| seen.push(e.seq));
    assert_eq!(drained, 3);
    assert_eq!(seen, vec![1, 2, 3]);
    assert_eq!(wq.dispatched_count(), 3);
    assert!(wq.is_empty());
}
