#![forbid(unsafe_code)]

use rxnu_mach::ipc_hash_kmsg_notify_right_darwin25::{
    ipc_kmsg_copyin_type, validate_kmsg_budget, IpcPortSetModel, IpcReverseHashTable,
    IpcSpaceRightsModel, MachNotifyWire, RightDeltaError, IS_FLAGS_BITS, KMSG_MAX_BODY_BYTES,
    KMSG_MAX_DESCRIPTORS, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_TYPE_MOVE_SEND,
    MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_TYPE_PORT_RECEIVE, MACH_MSG_TYPE_PORT_SEND,
    MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_NOTIFY_DEAD_NAME, MACH_NOTIFY_FIRST,
    MACH_NOTIFY_NO_SENDERS, MACH_NOTIFY_PORT_DELETED, MACH_NOTIFY_PORT_DESTROYED,
    MACH_NOTIFY_SEND_ONCE, MACH_NOTIFY_SEND_POSSIBLE, MACH_PORT_RIGHT_DEAD_NAME,
    MACH_PORT_RIGHT_RECEIVE, MACH_PORT_RIGHT_SEND,
};

#[test]
fn reverse_hash_insert_lookup_delete_and_rehash() {
    let mut ht = IpcReverseHashTable::with_capacity_pow2(8);
    for i in 0..20u64 {
        ht.insert(1, 0x1000 + i, (i + 1) as u32, i as u32);
    }
    assert_eq!(ht.len(), 20);
    assert!(ht.capacity() >= 32);
    assert_eq!(ht.lookup(1, 0x1005), Some((6, 5)));
    assert_eq!(ht.lookup(2, 0x1005), None);

    assert!(ht.delete(1, 0x1005));
    assert!(!ht.delete(1, 0x1005));
    assert_eq!(ht.lookup(1, 0x1005), None);
    assert_eq!(ht.len(), 19);
    // Re-insert into tombstone slot works cleanly.
    ht.insert(1, 0x1005, 99, 77);
    assert_eq!(ht.lookup(1, 0x1005), Some((99, 77)));
}

#[test]
fn kmsg_copyin_type_translation_and_budget() {
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_MOVE_RECEIVE), Some(MACH_MSG_TYPE_PORT_RECEIVE));
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_COPY_SEND), Some(MACH_MSG_TYPE_PORT_SEND));
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_MAKE_SEND), Some(MACH_MSG_TYPE_PORT_SEND));
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_MOVE_SEND), Some(MACH_MSG_TYPE_PORT_SEND));
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_MAKE_SEND_ONCE), Some(MACH_MSG_TYPE_PORT_SEND_ONCE));
    assert_eq!(ipc_kmsg_copyin_type(MACH_MSG_TYPE_MOVE_SEND_ONCE), Some(MACH_MSG_TYPE_PORT_SEND_ONCE));
    assert_eq!(ipc_kmsg_copyin_type(0), None);

    assert!(validate_kmsg_budget(KMSG_MAX_DESCRIPTORS, KMSG_MAX_BODY_BYTES));
    assert!(!validate_kmsg_budget(KMSG_MAX_DESCRIPTORS + 1, 1024));
    assert!(!validate_kmsg_budget(1, KMSG_MAX_BODY_BYTES + 1));
}

#[test]
fn mach_notify_constants_and_wire_roundtrip() {
    assert_eq!(MACH_NOTIFY_FIRST, 64);
    assert_eq!(MACH_NOTIFY_PORT_DELETED, 65);
    assert_eq!(MACH_NOTIFY_SEND_POSSIBLE, 66);
    assert_eq!(MACH_NOTIFY_PORT_DESTROYED, 69);
    assert_eq!(MACH_NOTIFY_NO_SENDERS, 70);
    assert_eq!(MACH_NOTIFY_SEND_ONCE, 71);
    assert_eq!(MACH_NOTIFY_DEAD_NAME, 72);

    let ns = MachNotifyWire::no_senders(0x103, 7);
    assert_eq!(MachNotifyWire::decode(&ns.encode()), Some(ns));
    let dn = MachNotifyWire::dead_name(0x203);
    assert_eq!(MachNotifyWire::decode(&dn.encode()), Some(dn));
    assert_eq!(MachNotifyWire::decode(&[0u8; 4]), None);
}

#[test]
fn port_set_fan_in_and_detach_on_destroy() {
    let mut ps = IpcPortSetModel::new(1);
    assert!(ps.add_member(10));
    assert!(ps.add_member(20));
    assert_eq!(ps.member_count(), 2);

    assert!(ps.post_from_member(10, 1001));
    assert!(ps.post_from_member(20, 2001));
    assert!(!ps.post_from_member(30, 3001));

    assert!(ps.detach_member(10));
    assert_eq!(ps.member_count(), 1);
    // Detached member's queued messages are purged.
    assert_eq!(ps.receive_next(), Some((20, 2001)));
    assert_eq!(ps.receive_next(), None);
}

#[test]
fn ipc_right_delta_overflow_underflow_and_removal() {
    assert_eq!(IS_FLAGS_BITS, 6);
    let mut space = IpcSpaceRightsModel::new();
    space.insert_right(0x103, MACH_PORT_RIGHT_SEND, 1).unwrap();
    assert_eq!(space.delta_urefs(0x103, MACH_PORT_RIGHT_SEND, 4), Ok(5));
    assert_eq!(
        space.delta_urefs(0x103, MACH_PORT_RIGHT_RECEIVE, 1),
        Err(RightDeltaError::InvalidRight)
    );
    assert_eq!(
        space.delta_urefs(0x103, MACH_PORT_RIGHT_SEND, u16::MAX as i32),
        Err(RightDeltaError::UrefsOverflow)
    );
    assert_eq!(
        space.delta_urefs(0x103, MACH_PORT_RIGHT_SEND, -10),
        Err(RightDeltaError::UrefsUnderflow)
    );
    assert_eq!(space.delta_urefs(0x103, MACH_PORT_RIGHT_SEND, -5), Ok(0));
    assert!(space.right(0x103).is_none());
}

#[test]
fn receive_death_converts_send_to_dead_name_and_notifies() {
    let mut space = IpcSpaceRightsModel::new();
    space.insert_right(0x303, MACH_PORT_RIGHT_SEND, 2).unwrap();
    assert!(space.request_dead_name(0x303));
    assert!(space.destroy_receive_target(0x303));
    assert_eq!(space.right(0x303).unwrap().right_type, MACH_PORT_RIGHT_DEAD_NAME);
    assert_eq!(space.notifications, vec![MachNotifyWire::dead_name(0x303)]);
}

#[test]
fn inactive_space_rejects_right_mutations() {
    let mut space = IpcSpaceRightsModel::new();
    space.is_active = false;
    assert_eq!(
        space.insert_right(0x403, MACH_PORT_RIGHT_SEND, 1),
        Err(RightDeltaError::SpaceInactive)
    );
    assert_eq!(
        space.delta_urefs(0x403, MACH_PORT_RIGHT_SEND, 1),
        Err(RightDeltaError::SpaceInactive)
    );
}
