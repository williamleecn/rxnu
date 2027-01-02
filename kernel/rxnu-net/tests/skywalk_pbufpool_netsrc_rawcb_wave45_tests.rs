#![forbid(unsafe_code)]

use rxnu_net::skywalk_pbufpool_netsrc_rawcb_darwin25::*;

#[test]
fn skywalk_pkt_flags_and_service_class_qos_mapping() {
    assert_eq!(PKT_F_WAKE_PKT, 0x400);
    assert_eq!(PKT_F_BACKGROUND, 0x8000);
    assert_eq!(PKT_F_L4S, 0x0000_8000_0000_0000);
    assert_ne!(PKT_F_USER_MASK & PKT_F_OPT_VLTAG, 0);
    assert_eq!(PKT_F_USER_MASK & PKT_F_FLOW_ID, 0);
    assert_eq!(KPKT_SC_MAX_CLASSES, 10);
    assert!(kpkt_sc_valid(KPKT_SC_VO));
    assert!(!kpkt_sc_valid(0xDEAD_BEEF));
    assert_eq!(kpkt_svc_idx(KPKT_SC_BE), 0);
    assert_eq!(kpkt_svc_idx(KPKT_SC_CTL), 9);

    let vo = kpkt_sc_to_qos(KPKT_SC_VO);
    assert_eq!(vo.dscp, 46);
    assert_eq!(vo.wmm_ac, WmmAc::Voice);
    let bk = kpkt_sc_to_qos(KPKT_SC_BK);
    assert_eq!(bk.dscp, 10);
    assert_eq!(bk.wmm_ac, WmmAc::Background);
    let def = kpkt_sc_to_qos(0x9999);
    assert_eq!(def.dscp, 0);
    assert_eq!(def.wmm_ac, WmmAc::BestEffort);
}

#[test]
fn skywalk_pkt_queue_fifo_prepend_concat() {
    let mut q1 = PktQueue::new();
    let mut q2 = PktQueue::new();
    assert!(q1.is_empty());
    q1.enqueue(10u32);
    q1.enqueue(20u32);
    q1.prepend(5u32);
    q2.enqueue(30u32);
    q2.enqueue(40u32);
    q1.concat(&mut q2);
    assert!(q2.is_empty());
    assert_eq!(q1.len(), 5);
    assert_eq!(q1.dequeue(), Some(5));
    assert_eq!(q1.dequeue(), Some(10));
    assert_eq!(q1.dequeue(), Some(20));
    assert_eq!(q1.dequeue(), Some(30));
    assert_eq!(q1.dequeue(), Some(40));
    assert_eq!(q1.dequeue(), None);
}

#[test]
fn pbufpool_magazine_cache_leak_and_double_free_guard() {
    let mut pool = PpBufPool::new(4, 128, 2, 2, PPF_KERNEL | PPF_BATCH);
    assert_eq!(pool.slab_free_len(), 4);
    assert!(!pool.has_leaks());

    let h0 = pool.alloc_for_cpu(0).unwrap();
    pool.data_mut(h0).unwrap()[0] = 0xAB;
    assert_eq!(pool.data(h0).unwrap()[0], 0xAB);
    assert!(pool.has_leaks());

    // Free into CPU 0 magazine cache, then double-free must fail
    pool.free_for_cpu(0, h0).unwrap();
    assert!(!pool.has_leaks());
    assert_eq!(pool.magazine_len(0), 1);
    assert_eq!(pool.free_for_cpu(0, h0), Err(PpError::DoubleFree));
    assert_eq!(pool.data(h0), Err(PpError::InvalidHandle));

    // Re-alloc on CPU 0 hits magazine cache and zeroes payload
    let h0_re = pool.alloc_for_cpu(0).unwrap();
    assert_eq!(h0_re.index, h0.index);
    assert_ne!(h0_re.generation, h0.generation);
    assert_eq!(pool.data(h0_re).unwrap()[0], 0);

    // Exhaust pool
    let h1 = pool.alloc_for_cpu(1).unwrap();
    let h2 = pool.alloc_for_cpu(1).unwrap();
    let h3 = pool.alloc_for_cpu(1).unwrap();
    assert_eq!(pool.alloc_for_cpu(0), Err(PpError::OutOfMemory));

    pool.free_for_cpu(0, h0_re).unwrap();
    pool.free_for_cpu(1, h1).unwrap();
    assert_eq!(pool.reap_caches(), 2);
    pool.close();
    assert_eq!(pool.alloc_for_cpu(0), Err(PpError::PoolClosed));
    pool.free_for_cpu(1, h2).unwrap();
    pool.free_for_cpu(1, h3).unwrap();
    assert_eq!(pool.stats(), (5, 5, 0));
}

#[test]
fn devtimer_cancel_reschedule_generation_state_machine() {
    let mut t = DevTimer::new();
    assert!(t.is_valid());
    assert!(!t.is_enabled());
    let g1 = t.set_relative(1_000, DEVTIMER_USECS_PER_SEC).unwrap();
    assert!(!t.poll_fire(999_999, g1));
    t.cancel();
    assert_eq!(t.cancels(), 1);
    // Stale token after cancel must not fire
    assert!(!t.poll_fire(2_000_000, g1));

    let g2 = t.set_absolute(5_000_000).unwrap();
    assert_ne!(g1, g2);
    assert!(t.poll_fire(5_000_000, g2));
    assert_eq!(t.fires(), 1);
    assert!(!t.is_enabled());

    t.invalidate();
    assert!(!t.is_valid());
    assert_eq!(t.set_relative(0, 100), None);
}

#[test]
fn etherdefs_classification_and_ethertypes() {
    let bcast = [0xff; 6];
    let mcast = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    let local = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let ucast = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    assert!(ether_is_broadcast(bcast));
    assert!(ether_is_multicast(mcast));
    assert!(!ether_is_unicast(mcast));
    assert!(ether_is_locally_administered(local));
    assert!(ether_is_unicast(ucast));
    assert_eq!(ether_oui(ucast), [0x00, 0x11, 0x22]);
    assert_eq!(ETHERTYPE_IP, 0x0800);
    assert_eq!(ETHERTYPE_IPV6, 0x86DD);
}

#[test]
fn netsrc_rfc6724_source_selection_scoring() {
    assert_eq!(NETSRC_CTLNAME, "com.apple.netsrc");
    assert_eq!(NETSRC_CURVERS, NETSRC_VERSION2);

    let dst = NetSrcAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let deprecated = NetSrcCandidate {
        src: NetSrcAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        flags: NETSRC_FLAG_IP6_DEPRECATED,
        ifindex: 4,
        min_rtt: 10,
        conn_attempts: 1,
        conn_successes: 1,
    };
    let ula = NetSrcCandidate {
        src: NetSrcAddr::V6([0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]),
        flags: 0,
        ifindex: 4,
        min_rtt: 12,
        conn_attempts: 2,
        conn_successes: 2,
    };
    let preferred_global = NetSrcCandidate {
        src: NetSrcAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99]),
        flags: NETSRC_FLAG_ROUTEABLE,
        ifindex: 4,
        min_rtt: 8,
        conn_attempts: 5,
        conn_successes: 5,
    };
    let req = NetSrcReq { ver: NETSRC_CURVERS, ifscope: 0, dst };
    let rep = netsrc_select_best(&req, &[deprecated, ula, preferred_global]).unwrap();
    assert_eq!(rep.src, preferred_global.src);
    assert_eq!(rep.label, 1);
    assert_eq!(rep.precedence, 40);
}

#[test]
fn raw_cb_wildcard_fanout_matching() {
    assert_eq!(RAW_SENDSPACE, 8192);
    assert_eq!(RAW_RCVSPACE, 8192);
    let src = NetSrcAddr::V4([10, 0, 0, 2]);
    let dst = NetSrcAddr::V4([10, 0, 0, 1]);
    let cbs = [
        RawCb { socket_id: 1, family: 2, protocol: 0, local_addr: None, foreign_addr: None, gencnt: 1 },
        RawCb { socket_id: 2, family: 2, protocol: 1, local_addr: Some(dst), foreign_addr: None, gencnt: 2 },
        RawCb { socket_id: 3, family: 2, protocol: 6, local_addr: None, foreign_addr: None, gencnt: 3 },
        RawCb { socket_id: 4, family: 30, protocol: 1, local_addr: None, foreign_addr: None, gencnt: 4 },
        RawCb { socket_id: 5, family: 2, protocol: 1, local_addr: Some(dst), foreign_addr: Some(src), gencnt: 5 },
    ];
    let matched = raw_cb_fanout(&cbs, 2, 1, src, dst);
    assert_eq!(matched, vec![1, 2, 5]);
}

#[test]
fn sockaddr_bounds_validation_and_comparison() {
    let mut sin_a = [0u8; 16];
    sin_a[0] = 16;
    sin_a[1] = AF_INET;
    sin_a[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let sin_b = sin_a;
    assert_eq!(sockaddr_validate(&sin_a), Ok((16, AF_INET)));
    assert!(sockaddr_equal(&sin_a, &sin_b));

    let mut bad_len = [0u8; 12];
    bad_len[0] = 12;
    bad_len[1] = AF_INET;
    assert!(sockaddr_validate(&bad_len).is_err());

    let mut sin6 = [0u8; 28];
    sin6[0] = 28;
    sin6[1] = AF_INET6;
    assert_eq!(sockaddr_validate(&sin6), Ok((28, AF_INET6)));
    assert!(!sockaddr_equal(&sin_a, &sin6));
}
