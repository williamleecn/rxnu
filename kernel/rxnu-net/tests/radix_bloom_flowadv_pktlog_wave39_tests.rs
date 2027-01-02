#![forbid(unsafe_code)]

use rxnu_net::radix_bloom_flowadv_pktlog_darwin25::*;

#[test]
fn test_radix_ipv4_overlapping_lpm_and_backtracking() {
    let mut rt = RadixIpv4Table::new();
    assert_eq!(RNF_NORMAL, 1);
    assert_eq!(RNF_ROOT, 2);
    assert_eq!(RNF_ACTIVE, 4);

    assert!(rt.insert([0, 0, 0, 0], 0, "default").is_none());
    assert!(rt.insert([10, 0, 0, 0], 8, "corp-10").is_none());
    assert!(rt.insert([10, 20, 30, 0], 24, "subnet-24").is_none());
    assert!(rt.insert([10, 20, 30, 42], 32, "host-32").is_none());
    assert_eq!(rt.len(), 4);

    assert_eq!(rt.match_lpm(&[10, 20, 30, 42]), Some((32, &"host-32")));
    assert_eq!(rt.match_lpm(&[10, 20, 30, 99]), Some((24, &"subnet-24")));
    // Backtracks past partial /24 branch to /8.
    assert_eq!(rt.match_lpm(&[10, 20, 31, 1]), Some((8, &"corp-10")));
    // Falls all the way back to /0 default.
    assert_eq!(rt.match_lpm(&[192, 0, 2, 1]), Some((0, &"default")));

    // Delete /32 and confirm backtracking to /24.
    assert_eq!(rt.delete([10, 20, 30, 42], 32), Some("host-32"));
    assert_eq!(rt.get_exact([10, 20, 30, 42], 32), None);
    assert_eq!(rt.match_lpm(&[10, 20, 30, 42]), Some((24, &"subnet-24")));
    assert_eq!(rt.len(), 3);
}

#[test]
fn test_radix_ipv6_overlapping_lpm_and_delete() {
    let mut rt = RadixIpv6Table::new();
    let p48 = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let p64 = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
    let h128 = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0x0a];
    let other_v6 = [0x26, 0x06, 0x28, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    rt.insert(p48, 48, "site-48");
    rt.insert(p64, 64, "lan-64");
    rt.insert(h128, 128, "node-128");

    assert_eq!(rt.match_lpm(&h128), Some((128, &"node-128")));
    let sibling = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0x0b];
    assert_eq!(rt.match_lpm(&sibling), Some((64, &"lan-64")));
    let other_subnet = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(rt.match_lpm(&other_subnet), Some((48, &"site-48")));
    assert_eq!(rt.match_lpm(&other_v6), None);

    assert_eq!(rt.delete(p64, 64), Some("lan-64"));
    assert_eq!(rt.match_lpm(&sibling), Some((48, &"site-48")));
}

#[test]
fn test_radix_replace_and_mask_normalization() {
    let mut rt = RadixIpv4Table::new();
    // Unmasked host bits should be normalized on insert & lookup.
    rt.insert([192, 168, 1, 200], 24, "first");
    assert_eq!(rt.get_exact([192, 168, 1, 0], 24), Some(&"first"));
    assert_eq!(rt.insert([192, 168, 1, 5], 24, "second"), Some("first"));
    assert_eq!(rt.len(), 1);
    assert_eq!(rt.match_lpm(&[192, 168, 1, 99]), Some((24, &"second")));
}

#[test]
fn test_net_bloom_filter_zero_false_negatives_and_clear() {
    let mut bf = NetBloomFilter::new(NET_BLOOM_DEFAULT_BITS);
    assert_eq!(bf.num_bits(), 1024);
    assert_eq!(bf.bits_set(), 0);

    for i in 0u32..120 {
        let key = i.to_le_bytes();
        bf.insert(&key);
    }
    assert!(bf.bits_set() > 0);
    assert!(bf.bits_set() <= 1024);

    // Zero false negatives invariant.
    for i in 0u32..120 {
        let key = i.to_le_bytes();
        assert!(bf.contains(&key), "false negative for {i}");
    }

    // Clear resets all bits.
    bf.clear();
    assert_eq!(bf.bits_set(), 0);
    assert!(!bf.contains(&0u32.to_le_bytes()));
}

#[test]
fn test_flowadv_suspend_congest_and_resume() {
    assert_eq!(FADV_SUCCESS, 0);
    assert_eq!(FADV_FLOW_CONTROLLED, 1);
    assert_eq!(FADV_SUSPENDED, 2);
    assert_eq!(FADV_CONGESTED, 3);

    let mut tbl = FlowadvTable::new();
    assert!(!tbl.is_flow_blocked(42));

    let e1 = tbl.report(42, 1, FADV_SUSPENDED, FCE_EVENT_TYPE_FLOW_CONTROL_FEEDBACK);
    assert_eq!(e1.code, FADV_SUSPENDED);
    assert!(tbl.is_flow_blocked(42));

    let e2 = tbl.report(42, 1, FADV_CONGESTED, FCE_EVENT_TYPE_CONGESTION_EXPERIENCED);
    assert_eq!(e2.congestion_cnt, 1);
    assert_eq!(e2.l4s_ce_cnt, 1);

    assert!(tbl.resume(42));
    assert!(!tbl.is_flow_blocked(42));
    assert_eq!(tbl.get(42).unwrap().code, FADV_SUCCESS);
    assert!(!tbl.resume(999));
}

#[test]
fn test_if_ports_used_65536_wake_bitmap() {
    assert_eq!(IP_PORTRANGE_SIZE, 65536);
    let mut bm = NetPortUsageBitmap::new();
    assert_eq!(bm.used_count(), 0);
    assert!(bm.mark_used(0));
    assert!(!bm.mark_used(0)); // idempotent
    assert!(bm.mark_used(443));
    assert!(bm.mark_used(5353));
    assert!(bm.mark_used(65535));
    assert_eq!(bm.used_count(), 4);

    assert!(bm.is_used(0));
    assert!(bm.is_used(443));
    assert!(bm.is_used(5353));
    assert!(bm.is_used(65535));
    assert!(!bm.is_used(80));

    assert!(bm.clear_port(443));
    assert!(!bm.clear_port(443));
    assert!(!bm.is_used(443));
    assert_eq!(bm.used_count(), 3);
}

#[test]
fn test_multi_layer_pkt_log_correlation_codec() {
    assert_eq!(MPKL_VERSION, 1);
    assert_eq!(MPKL_PROTOCOL_PHYSICAL, 0);
    assert_eq!(MPKL_PROTOCOL_WIFI, 30);
    assert_eq!(MPKL_PROTOCOL_TCP, 100);
    assert_eq!(MPKL_TOPMOST_LAYER, 255);
    assert_eq!(MPKL_ENTRY_WIRE_SIZE, 44);

    let entry = MpklCorrelationWire {
        version: MPKL_VERSION,
        cur_proto: MPKL_PROTOCOL_TCP,
        prev_proto: MPKL_PROTOCOL_WIFI,
        flags: 0x03,
        cur_uuid: [0x11; 16],
        prev_uuid: [0x22; 16],
        cur_len: 1460,
        log_seqn: 9876,
    };
    let enc = entry.encode();
    assert_eq!(enc.len(), 44);
    assert_eq!(MpklCorrelationWire::decode(&enc), Some(entry));

    let mut bad = enc;
    bad[0] = 99;
    assert_eq!(MpklCorrelationWire::decode(&bad), None);
    assert_eq!(MpklCorrelationWire::decode(&enc[..10]), None);
}
