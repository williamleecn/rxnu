#![forbid(unsafe_code)]

use rxnu_mach::ipc_importance_service_eventlink_darwin25::{
    EventlinkOutcome, EventlinkSide, ImportanceDonationDag, IpcEventlinkPair, IpcImportanceElem,
    IpcImportanceTask, IpcMqueueAccounting, IpcServicePortLabel, PortSyncLinkState,
    IIE_TYPE_BITS, IIE_TYPE_INHERIT, IIE_TYPE_MASK, IIE_TYPE_TASK, IPC_EVENTLINK_FORCE_WAKEUP,
    IPC_EVENTLINK_HANDOFF, IPC_EVENTLINK_NONE, IPC_EVENTLINK_NO_WAIT, IPC_EVENTLINK_TYPE_NO_COPYIN,
    IPC_EVENTLINK_TYPE_WITH_COPYIN, MACH_PORT_QLIMIT_BASIC, MACH_PORT_QLIMIT_DEFAULT,
    MACH_PORT_QLIMIT_KERNEL, MACH_PORT_QLIMIT_LARGE, MACH_PORT_QLIMIT_MAX, MACH_PORT_QLIMIT_MIN,
    MACH_PORT_QLIMIT_SMALL, MACH_PORT_QLIMIT_ZERO, SERVICE_PORT_MAX_NAME_LEN,
    THREAD_ASSOCIATE_WILD, XPC_DOMAIN_PORT,
};

#[test]
fn importance_elem_bits_and_external_boost_accounting() {
    assert_eq!(IIE_TYPE_BITS, 1);
    assert_eq!(IIE_TYPE_MASK, 1);
    assert_eq!(IIE_TYPE_TASK, 0);
    assert_eq!(IIE_TYPE_INHERIT, 1);

    let mut elem = IpcImportanceElem::new(IIE_TYPE_INHERIT, 3);
    assert_eq!(elem.elem_type(), IIE_TYPE_INHERIT);
    assert_eq!(elem.refs(), 3);
    assert_eq!(elem.extern_net(), 0);

    elem.add_extern(4);
    assert_eq!(elem.extern_net(), 4);
    assert!(elem.drop_extern(3));
    assert_eq!(elem.extern_net(), 1);
    assert!(!elem.drop_extern(2));
}

#[test]
fn importance_task_flags_and_transitive_dag_cycle_rejection() {
    let mut dag = ImportanceDonationDag::new();
    let mut donor = IpcImportanceTask::new(1, true, true);
    donor.iit_denap = true;
    donor.iit_live_donor = true;
    let mid = IpcImportanceTask::new(2, true, false);
    let leaf = IpcImportanceTask::new(3, true, false);
    let non_recv = IpcImportanceTask::new(4, false, false);

    assert!(donor.is_active_donor());
    assert!(!mid.is_active_donor());
    let mut non_recv_mut = non_recv;
    assert!(!non_recv_mut.apply_boost(1));

    dag.upsert_task(donor);
    dag.upsert_task(mid);
    dag.upsert_task(leaf);

    assert!(dag.add_donation(1, 2));
    assert!(dag.add_donation(2, 3));
    // Cycles must be rejected.
    assert!(!dag.add_donation(3, 1));
    assert!(!dag.add_donation(2, 2));

    assert!(dag.is_boosted(1));
    assert!(dag.is_boosted(2));
    assert!(dag.is_boosted(3));

    dag.remove_donation(1, 2);
    assert!(!dag.is_boosted(2));
    assert!(!dag.is_boosted(3));
}

#[test]
fn service_port_label_guard_throttled_and_report_crash() {
    assert_eq!(XPC_DOMAIN_PORT, 7);
    let mut label = IpcServicePortLabel::new(
        0xCAFE_1234,
        0x103,
        true,
        XPC_DOMAIN_PORT,
        "com.apple.ReportCrash.Jetsam",
    );
    assert!(label.throttled);
    assert_eq!(label.domain, XPC_DOMAIN_PORT);
    assert!(label.verify_guard_context(0xCAFE_1234));
    assert!(!label.verify_guard_context(0xBAD));
    assert!(label.is_report_crash());

    label.set_launchd_attr(0x203, 0x9999);
    assert_eq!(label.launchd_name, 0x203);
    assert!(label.verify_guard_context(0x9999));

    let long_name = "x".repeat(SERVICE_PORT_MAX_NAME_LEN + 50);
    let bounded = IpcServicePortLabel::new(0, 0, false, XPC_DOMAIN_PORT, &long_name);
    assert_eq!(bounded.service_name.len(), SERVICE_PORT_MAX_NAME_LEN);
    assert!(!bounded.is_report_crash());
}

#[test]
fn eventlink_constants_and_wild_association_guard() {
    assert_eq!(IPC_EVENTLINK_NONE, 0);
    assert_eq!(IPC_EVENTLINK_NO_WAIT, 0x1);
    assert_eq!(IPC_EVENTLINK_HANDOFF, 0x2);
    assert_eq!(IPC_EVENTLINK_FORCE_WAKEUP, 0x4);
    assert_eq!(IPC_EVENTLINK_TYPE_NO_COPYIN, 0x1);
    assert_eq!(IPC_EVENTLINK_TYPE_WITH_COPYIN, 0x2);
    assert_eq!(THREAD_ASSOCIATE_WILD, u64::MAX);

    let mut pair = IpcEventlinkPair::new();
    assert_eq!(
        pair.wait(EventlinkSide::Server, IPC_EVENTLINK_NONE),
        EventlinkOutcome::RejectedNoThread
    );
    pair.associate_thread(EventlinkSide::Server, 100);
    assert_eq!(
        pair.wait(EventlinkSide::Server, IPC_EVENTLINK_NO_WAIT),
        EventlinkOutcome::WouldBlock
    );
}

#[test]
fn eventlink_handoff_and_counter_wrap() {
    let mut pair = IpcEventlinkPair::new();
    pair.associate_thread(EventlinkSide::Server, 10);
    pair.associate_thread(EventlinkSide::Client, 20);

    // Server waits, Client signals with handoff.
    assert_eq!(
        pair.wait(EventlinkSide::Server, IPC_EVENTLINK_NONE),
        EventlinkOutcome::Waiting { expected_counter: 1 }
    );
    assert_eq!(
        pair.signal(EventlinkSide::Client, IPC_EVENTLINK_HANDOFF),
        EventlinkOutcome::SignaledPeer { woke_peer: true, handoff: true }
    );
    assert!(pair.endpoints[EventlinkSide::Server as usize].pending_handoff);

    // Consume pending signal after wraparound from u64::MAX -> 0.
    pair.endpoints[EventlinkSide::Server as usize].sync_counter = u64::MAX;
    pair.endpoints[EventlinkSide::Server as usize].wait_counter = u64::MAX;
    assert_eq!(
        pair.signal(EventlinkSide::Client, IPC_EVENTLINK_FORCE_WAKEUP),
        EventlinkOutcome::SignaledPeer { woke_peer: true, handoff: false }
    );
    assert_eq!(
        pair.wait(EventlinkSide::Server, IPC_EVENTLINK_NONE),
        EventlinkOutcome::ConsumedSignal { sync_counter: 0 }
    );

    pair.disassociate_thread(EventlinkSide::Client);
    assert_eq!(
        pair.endpoints[EventlinkSide::Client as usize].associated_thread,
        THREAD_ASSOCIATE_WILD
    );
}

#[test]
fn mqueue_qlimit_bounds_and_seqno_accounting() {
    assert_eq!(MACH_PORT_QLIMIT_ZERO, 0);
    assert_eq!(MACH_PORT_QLIMIT_BASIC, 5);
    assert_eq!(MACH_PORT_QLIMIT_SMALL, 16);
    assert_eq!(MACH_PORT_QLIMIT_LARGE, 1024);
    assert_eq!(MACH_PORT_QLIMIT_KERNEL, 65534);
    assert_eq!(MACH_PORT_QLIMIT_MIN, MACH_PORT_QLIMIT_ZERO);
    assert_eq!(MACH_PORT_QLIMIT_DEFAULT, MACH_PORT_QLIMIT_BASIC);
    assert_eq!(MACH_PORT_QLIMIT_MAX, MACH_PORT_QLIMIT_LARGE);

    let mut mq = IpcMqueueAccounting::new(2);
    assert!(mq.try_enqueue(false));
    assert!(mq.try_enqueue(false));
    assert!(mq.is_full());
    assert!(!mq.try_enqueue(false));
    // Kernel sender bypasses user qlimit up to MACH_PORT_QLIMIT_KERNEL.
    assert!(mq.try_enqueue(true));
    assert_eq!(mq.imq_msgcount, 3);

    assert_eq!(mq.try_dequeue(), Some(0));
    assert_eq!(mq.try_dequeue(), Some(1));
    assert_eq!(mq.try_dequeue(), Some(2));
    assert_eq!(mq.try_dequeue(), None);
    assert!(!mq.set_qlimit(MACH_PORT_QLIMIT_MAX + 1));
    assert!(mq.set_qlimit(MACH_PORT_QLIMIT_SMALL));
}

#[test]
fn mqueue_sync_link_states_and_seqno_wrap() {
    let mut mq = IpcMqueueAccounting::default();
    assert_eq!(mq.sync_link_state, PortSyncLinkState::Any);
    for state in [
        PortSyncLinkState::WorkloopKnote,
        PortSyncLinkState::WorkloopStash,
        PortSyncLinkState::RcvThread,
        PortSyncLinkState::SpecialReplyOwner,
        PortSyncLinkState::Any,
    ] {
        mq.sync_link_state = state;
        assert_eq!(mq.sync_link_state, state);
    }

    mq.imq_seqno = u32::MAX;
    assert!(mq.try_enqueue(false));
    assert_eq!(mq.try_dequeue(), Some(u32::MAX));
    assert_eq!(mq.imq_seqno, 0);
}
