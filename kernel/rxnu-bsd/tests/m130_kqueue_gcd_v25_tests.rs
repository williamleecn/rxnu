//! Stage M130 (`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone & 26 Intel VT-d
//! IOMMU Domains!) — External Host Integration Tests for `KqueueGcdV25Subsystem` (`#375 kevent_id`,
//! `KeventIdQosWire` 64B Codec, `EVFILT_USER = -10` `NOTE_FF*` / `NOTE_TRIGGER` / `EV_CLEAR` /
//! `EV_ONESHOT` / `EV_DISPATCH`, `EVFILT_MACHPORT = -8` Inline Message Wakeup & `data_out_va`
//! Copyout, `EVFILT_SOCK = -13` Socket State Events, `sysctl [1, 211]` `v25.0.0` GA Summary), and
//! End-to-End `Phase26Hub` (`M126..M130`) Integration & Atomic `on_process_exit` Reclamation.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue_gcd_v25::*;

fn make_kevent(ident: u64, filter: i16, flags: u16, fflags: u32, udata: u64) -> KeventIdQosWire {
    KeventIdQosWire {
        ident,
        filter,
        flags,
        qos: 0x21,
        udata,
        fflags,
        ..Default::default()
    }
}

fn user_ev(ident: u64, flags: u16, fflags: u32, udata: u64) -> KeventIdQosWire {
    make_kevent(ident, EVFILT_USER_DARWIN, flags, fflags, udata)
}

#[test]
fn test_m130_01_v25_ga_constants_and_gcd_filter_identifiers() {
    assert_eq!((SYS_KEVENT64_NUM, SYS_KEVENT_QOS_NUM, SYS_KEVENT_ID_NUM), (369, 374, 375));
    assert_eq!(KERN_KQUEUE_GCD_V25_SUMMARY_OID, 211);
    assert_eq!(RXNU_V25_RELEASE_TAG, "v25.0.0");
    assert_eq!(RXNU_V25_MILESTONE_COUNT, 130);
    assert_eq!(RXNU_V25_VTD_DOMAINS, 26);
    assert_eq!(RXNU_V25_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (EVFILT_MACHPORT_DARWIN, EVFILT_USER_DARWIN, EVFILT_SOCK_DARWIN),
        (-8, -10, -13)
    );
    assert_eq!(KEVENT_ID_WIRE_LEN, 64);
    assert_eq!((NOTE_CONNINFO_UPDATED, NOTE_CONNECTED, NOTE_DISCONNECTED), (0x01, 0x02, 0x04));
}

#[test]
fn test_m130_02_kevent_id_qos_wire_64b_codec_roundtrip() {
    assert_eq!(KeventIdQosWire::SIZE, 64);
    let wire = KeventIdQosWire {
        ident: 0x1234_5678_9ABC_DEF0,
        filter: EVFILT_MACHPORT_DARWIN,
        flags: EV_ADD_FLAG | EV_CLEAR_FLAG | EV_DISPATCH_FLAG,
        qos: 0x0021_0000,
        udata: 0xCAFE_BABE_0000_0130,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0x0000_0007,
        data: 128,
        ext: [0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0x9999_AAAA_BBBB_CCCC, 0],
    };
    let encoded = wire.encode();
    assert_eq!(encoded.len(), KEVENT_ID_WIRE_LEN);
    assert_eq!(KeventIdQosWire::decode(&encoded), Some(wire));
    assert_eq!(
        KeventIdQosWire::decode(&KeventIdQosWire::default().encode()),
        Some(KeventIdQosWire::default())
    );
    assert_eq!(KeventIdQosWire::decode(&encoded[..63]), None);
    assert_eq!(KeventIdQosWire::decode(&[]), None);
}

#[test]
fn test_m130_03_evfilt_user_fflags_bitwise_algebra_and_ev_clear() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id) = (13003u32, 0x5001u64);

    assert_eq!(sub.process_kevent_id_batch_raw(pid, 0, &[], 4), Err(Errno::Einval));
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[make_kevent(1, -99, EV_ADD_FLAG, 0, 0)], 4),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[user_ev(1, EV_ADD_FLAG | EV_DELETE_FLAG, 0, 0)], 4),
        Err(Errno::Einval)
    );

    // 1. Register `EVFILT_USER` with `EV_ADD | EV_CLEAR` and initial `NOTE_FFCOPY | 0x00AA_0055`.
    let add = user_ev(42, EV_ADD_FLAG | EV_CLEAR_FLAG, NOTE_FFCOPY | 0x00AA_0055, 0xABCD);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[add], 4).unwrap().len(), 0);

    // 2. Apply `NOTE_FFOR | 0x0000_0F00` (not yet triggered), then `NOTE_FFAND` + `NOTE_TRIGGER`.
    let or_upd = user_ev(42, 0, NOTE_FFOR | 0x0000_0F00, 0xABCD);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[or_upd], 4).unwrap().len(), 0);

    let and_trig = user_ev(42, 0, NOTE_FFAND | NOTE_TRIGGER | 0x000F_0FFF, 0xABCD);
    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[and_trig], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags, evs[0].udata),
        (42, EVFILT_USER_DARWIN, 0x000A_0F55, 0xABCD)
    );
    assert_eq!(sub.user_triggers_count(), 1);

    // 3. `EV_CLEAR` resets ready state and stored `user_fflags` after retrieval.
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}

#[test]
fn test_m130_04_evfilt_user_ev_oneshot_and_ev_dispatch_semantics() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id) = (13004u32, 0x5002u64);

    // `EV_ONESHOT`: automatically deletes knote on first delivery.
    let oneshot = user_ev(100, EV_ADD_FLAG | EV_ONESHOT_FLAG, NOTE_FFCOPY | NOTE_TRIGGER | 0x11, 0x100);
    let out1 = sub.process_kevent_id_batch_raw(pid, kq_id, &[oneshot], 4).unwrap();
    assert_eq!((out1.len(), out1[0].fflags), (1, 0x11));
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[user_ev(100, EV_DELETE_FLAG, 0, 0)], 0),
        Err(Errno::Enoent)
    );

    // `EV_DISPATCH`: disables knote after delivery until explicitly re-enabled via `EV_ENABLE`.
    let disp = user_ev(
        200,
        EV_ADD_FLAG | EV_DISPATCH_FLAG | EV_CLEAR_FLAG,
        NOTE_FFCOPY | NOTE_TRIGGER | 0x22,
        0x200,
    );
    let out2 = sub.process_kevent_id_batch_raw(pid, kq_id, &[disp], 4).unwrap();
    assert_eq!((out2.len(), out2[0].fflags), (1, 0x22));

    let trig_disabled = user_ev(200, 0, NOTE_FFCOPY | NOTE_TRIGGER | 0x33, 0x200);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[trig_disabled], 4).unwrap().len(), 0);

    let rearm = user_ev(200, EV_ENABLE_FLAG, NOTE_FFNOP, 0x200);
    let out3 = sub.process_kevent_id_batch_raw(pid, kq_id, &[rearm], 4).unwrap();
    assert_eq!((out3.len(), out3[0].fflags), (1, 0x33));
}

#[test]
fn test_m130_05_evfilt_machport_inline_message_delivery() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id, port_id) = (13005u32, 0x6001u64, 0x1303u64);

    assert_eq!(sub.notify_machport_message_raw(pid, 0, port_id, b"x"), Err(Errno::Einval));
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, 0, b"x"), Err(Errno::Einval));
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, port_id, b"x"), Ok(false));

    let reg = make_kevent(
        port_id,
        EVFILT_MACHPORT_DARWIN,
        EV_ADD_FLAG | EV_CLEAR_FLAG,
        MACH_RCV_MSG_FFLAG,
        0x7777,
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[reg], 4).unwrap().len(), 0);
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, 0x9999, b"miss"), Ok(false));

    let msg = b"RXNU_V25_GCD_MACH_INLINE_MSG";
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, port_id, msg), Ok(true));
    assert_eq!(sub.machport_wakeups_count(), 1);

    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags, evs[0].data, evs[0].ext[0]),
        (port_id, EVFILT_MACHPORT_DARWIN, MACH_RCV_MSG_FFLAG, msg.len() as i64, msg.len() as u64)
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}

#[test]
fn test_m130_06_evfilt_sock_connected_and_disconnected_notifications() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id, sock_fd) = (13006u32, 0x7001u64, 9u64);

    assert_eq!(sub.notify_socket_event_raw(pid, 0, sock_fd, NOTE_CONNECTED), Err(Errno::Einval));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, 0), Err(Errno::Einval));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_CONNECTED), Ok(false));

    let reg = make_kevent(
        sock_fd,
        EVFILT_SOCK_DARWIN,
        EV_ADD_FLAG | EV_CLEAR_FLAG,
        NOTE_CONNECTED | NOTE_DISCONNECTED | NOTE_CONNINFO_UPDATED,
        0x8888,
    );
    sub.process_kevent_id_batch_raw(pid, kq_id, &[reg], 0).unwrap();

    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_CONNECTED), Ok(true));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_DISCONNECTED), Ok(true));
    assert_eq!(sub.sock_events_count(), 2);

    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags),
        (sock_fd, EVFILT_SOCK_DARWIN, NOTE_CONNECTED | NOTE_DISCONNECTED)
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}
