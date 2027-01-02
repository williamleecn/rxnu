#![forbid(unsafe_code)]

use rxnu_net::net_kev_ifstatus_iff_ecmp_darwin25::{
    select_ecmp_route, IfWifiStatusV1, IffFilterChain, IffFilterEntry, IffVerdict, KevEvent,
    MbList, ProtoDemuxTable, RtMetricsLite, ScopedEcmpRoute, Wave42Error, EJUSTRETURN,
    IF_WIFI_CONFIG_FREQUENCY_5_0_GHZ, IF_WIFI_CONFIG_FREQUENCY_VALID,
    IF_WIFI_DL_EFFECTIVE_BANDWIDTH_VALID, IF_WIFI_DL_MAX_BANDWIDTH_VALID,
    IF_WIFI_LINK_QUALITY_METRIC_VALID, IF_WIFI_STATUS_REPORT_VERSION_1,
    IF_WIFI_UL_EFFECTIVE_BANDWIDTH_VALID, IF_WIFI_UL_MAX_BANDWIDTH_VALID, KEV_DL_LINK_ON,
    KEV_DL_LOW_POWER_MODE_CHANGED, KEV_DL_SUBCLASS, KEV_EVENT_HDR_LEN, KEV_INET6_DEFROUTER,
    KEV_INET6_SUBCLASS, KEV_INET_NEW_ADDR, KEV_INET_SUBCLASS, RTF_IFSCOPE, RTF_ROUTER,
};
use core::sync::atomic::{AtomicUsize, Ordering};

static PROTO_COUNT: AtomicUsize = AtomicUsize::new(0);

fn dummy_proto_handler(_proto: u32, _pkt: Vec<u8>) {
    PROTO_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn filter_pass(_proto: u32, pkt: &mut Vec<u8>) -> i32 {
    pkt.push(0xAA);
    0
}

fn filter_consume(_proto: u32, _pkt: &mut Vec<u8>) -> i32 {
    EJUSTRETURN
}

fn filter_drop(_proto: u32, _pkt: &mut Vec<u8>) -> i32 {
    1 // EPERM
}

#[test]
fn test_kev_event_wire_roundtrip_and_subclass_validation() {
    let ev = KevEvent {
        vendor_code: 1,
        kev_class: 2,
        kev_subclass: KEV_DL_SUBCLASS,
        event_code: KEV_DL_LOW_POWER_MODE_CHANGED,
        payload: vec![0x01, 0x02, 0x03, 0x04],
    };
    assert!(ev.is_valid_net_code());
    let wire = ev.encode();
    assert_eq!(wire.len(), KEV_EVENT_HDR_LEN + 4);
    assert_eq!(KevEvent::decode(&wire).unwrap(), ev);

    let inet_ev = KevEvent {
        vendor_code: 1, kev_class: 2,
        kev_subclass: KEV_INET_SUBCLASS, event_code: KEV_INET_NEW_ADDR, payload: vec![],
    };
    assert!(inet_ev.is_valid_net_code());

    let inet6_ev = KevEvent {
        vendor_code: 1, kev_class: 2,
        kev_subclass: KEV_INET6_SUBCLASS, event_code: KEV_INET6_DEFROUTER, payload: vec![],
    };
    assert!(inet6_ev.is_valid_net_code());

    let bad_ev = KevEvent {
        vendor_code: 1, kev_class: 2,
        kev_subclass: KEV_DL_SUBCLASS, event_code: KEV_DL_LINK_ON + 100, payload: vec![],
    };
    assert!(!bad_ev.is_valid_net_code());
    assert_eq!(KevEvent::decode(&wire[..8]), Err(Wave42Error::BufferTooShort));
}

#[test]
fn test_if_wifi_status_v1_codec_and_validation() {
    let st = IfWifiStatusV1 {
        version: IF_WIFI_STATUS_REPORT_VERSION_1,
        valid_bitmask: IF_WIFI_LINK_QUALITY_METRIC_VALID
            | IF_WIFI_UL_EFFECTIVE_BANDWIDTH_VALID
            | IF_WIFI_UL_MAX_BANDWIDTH_VALID
            | IF_WIFI_DL_EFFECTIVE_BANDWIDTH_VALID
            | IF_WIFI_DL_MAX_BANDWIDTH_VALID
            | IF_WIFI_CONFIG_FREQUENCY_VALID,
        link_quality_metric: 85,
        ul_effective_bandwidth: 50_000_000,
        ul_max_bandwidth: 100_000_000,
        dl_effective_bandwidth: 200_000_000,
        dl_max_bandwidth: 400_000_000,
        ul_effective_latency_ms: 4,
        config_frequency: IF_WIFI_CONFIG_FREQUENCY_5_0_GHZ,
        scan_count: 1,
        scan_duration_ms: 120,
    };
    let wire = st.encode();
    assert_eq!(IfWifiStatusV1::decode(&wire).unwrap(), st);

    let mut bad_ver = st;
    bad_ver.version = 99;
    assert_eq!(bad_ver.validate(), Err(Wave42Error::InvalidVersion));

    let mut bad_bw = st;
    bad_bw.ul_effective_bandwidth = bad_bw.ul_max_bandwidth + 1;
    assert_eq!(bad_bw.validate(), Err(Wave42Error::InvalidLength));
}

#[test]
fn test_kpi_interfacefilter_chain_pass_ejustreturn_drop() {
    let mut chain = IffFilterChain::new();
    chain.attach(IffFilterEntry {
        name: "tag".to_string(),
        protocol_family: 0,
        on_input: filter_pass,
    });
    let mut pkt = vec![1, 2, 3];
    assert_eq!(chain.run_input(2, &mut pkt), IffVerdict::Pass);
    assert_eq!(pkt, vec![1, 2, 3, 0xAA]);

    chain.attach(IffFilterEntry {
        name: "consume".to_string(),
        protocol_family: 2,
        on_input: filter_consume,
    });
    let mut pkt2 = vec![9];
    assert_eq!(chain.run_input(2, &mut pkt2), IffVerdict::ConsumeJustReturn);
    // Different protocol family bypasses filter_consume.
    let mut pkt3 = vec![9];
    assert_eq!(chain.run_input(30, &mut pkt3), IffVerdict::Pass);

    assert!(chain.detach("consume"));
    chain.attach(IffFilterEntry {
        name: "drop".to_string(),
        protocol_family: 0,
        on_input: filter_drop,
    });
    assert_eq!(chain.run_input(2, &mut pkt2), IffVerdict::Drop(1));
}

#[test]
fn test_kpi_protocol_demux_registration_and_delivery() {
    let mut table = ProtoDemuxTable::new();
    table.register(2, dummy_proto_handler).unwrap();
    assert_eq!(
        table.register(2, dummy_proto_handler),
        Err(Wave42Error::ProtocolAlreadyRegistered)
    );
    let before = PROTO_COUNT.load(Ordering::Relaxed);
    table.input(2, vec![0x45, 0x00]).unwrap();
    assert_eq!(PROTO_COUNT.load(Ordering::Relaxed), before + 1);
    assert_eq!(table.delivered_count, 1);
    assert_eq!(table.input(99, vec![]), Err(Wave42Error::ProtocolNotFound));
    assert!(table.unregister(2));
}

#[test]
fn test_scoped_ecmp_route_selection() {
    let routes = vec![
        ScopedEcmpRoute {
            ifindex: 1, flags: RTF_ROUTER, next_hop: "10.0.0.1".to_string(),
            metrics: RtMetricsLite::default(),
        },
        ScopedEcmpRoute {
            ifindex: 2, flags: RTF_IFSCOPE | RTF_ROUTER, next_hop: "192.168.1.1".to_string(),
            metrics: RtMetricsLite::default(),
        },
        ScopedEcmpRoute {
            ifindex: 2, flags: RTF_IFSCOPE | RTF_ROUTER, next_hop: "192.168.1.2".to_string(),
            metrics: RtMetricsLite::default(),
        },
    ];
    assert_eq!(select_ecmp_route(&routes, None, 0).unwrap().next_hop, "10.0.0.1");
    assert_eq!(select_ecmp_route(&routes, Some(2), 0).unwrap().next_hop, "192.168.1.1");
    assert_eq!(select_ecmp_route(&routes, Some(2), 1).unwrap().next_hop, "192.168.1.2");
    assert_eq!(
        select_ecmp_route(&routes, Some(99), 0),
        Err(Wave42Error::NoMatchingRoute)
    );
}

#[test]
fn test_rt_metrics_lite_ewma_rtt() {
    let mut m = RtMetricsLite { rmx_mtu: 1500, ..RtMetricsLite::default() };
    m.update_rtt(1000);
    assert_eq!(m.rmx_rtt_us, 1000);
    assert_eq!(m.rmx_rttvar_us, 500);
    m.update_rtt(1800);
    assert_eq!(m.rmx_rtt_us, 1100);
    assert_eq!(m.rmx_rttvar_us, 575);
}

#[test]
fn test_mblist_append_concat_and_split_invariants() {
    let mut a = MbList::new();
    a.append(vec![1; 10]);
    a.append(vec![2; 20]);
    assert_eq!((a.count, a.bytes), (2, 30));

    assert_eq!(a.append_list(MbList::new()), Err(Wave42Error::EmptyAppendList));

    let mut b = MbList::new();
    b.append(vec![3; 30]);
    b.append(vec![4; 40]);
    a.append_list(b).unwrap();
    assert_eq!((a.count, a.bytes), (4, 100));

    let tail = a.split_at(2);
    assert_eq!((a.count, a.bytes), (2, 30));
    assert_eq!((tail.count, tail.bytes), (2, 70));
    assert_eq!(a.pop_front().unwrap().len(), 10);
    assert_eq!((a.count, a.bytes), (1, 20));
}
