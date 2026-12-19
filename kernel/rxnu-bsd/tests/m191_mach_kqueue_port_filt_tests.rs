#![forbid(unsafe_code)]

//! Stage M191 (`v37.1.0`, Phase XXXIX) — External Host Integration Tests for Darwin 24.2 Mach
//! `EVFILT_MACHPORT` / `filt_machport` Zero-Copy Direct Knote Linker & Single-Consumer Turnstile
//! QoS Wake Chain (`/dev/machknote`, `MachKnoteAttachWire` `48B` & `MachKnoteDirectWakeWire` `40B`
//! Codecs, Per-Port Propagated Waiter QoS, `MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER` Highest-QoS
//! Wake vs Broadcast, `MKNOTE_FFLAG_MACH_RCV_MSG_INLINE` Zero-Copy Receive Bounds, Sender-Over-Waiter
//! Turnstile QoS Boost Propagation, `MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE` `euid == 0` Privilege
//! Guard, 64-Knote `Enomem` Capacity, `on_process_exit` Teardown, and `sysctl [1, 272]`
//! `kern.mach_kqueue_port_filt_summary`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_kqueue_port_filt::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn attach_knote(
    sub: &MachKqueuePortFiltSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    kq_id: u32,
    port_name: u32,
    fflags: u32,
    waiter_qos: u32,
    rcv_buf_size: u64,
) -> Result<MachKnoteAttachWire, Errno> {
    let mut buf =
        MachKnoteAttachWire::new_attach(kq_id, port_name, fflags, waiter_qos, rcv_buf_size)
            .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKNOTE_IOC_ATTACH_DETACH, &mut buf)?;
    assert_eq!(n, MACH_KNOTE_ATTACH_WIRE_LEN);
    Ok(MachKnoteAttachWire::decode(&buf).unwrap())
}

fn detach_knote(
    sub: &MachKqueuePortFiltSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    knote_id_in: u32,
) -> Result<MachKnoteAttachWire, Errno> {
    let mut buf = MachKnoteAttachWire::new_detach(knote_id_in).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKNOTE_IOC_ATTACH_DETACH, &mut buf)?;
    assert_eq!(n, MACH_KNOTE_ATTACH_WIRE_LEN);
    Ok(MachKnoteAttachWire::decode(&buf).unwrap())
}

fn post_wake(
    sub: &MachKqueuePortFiltSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    port_name: u32,
    sender_qos: u32,
    msg_bytes: u32,
    flags: u32,
    msg_tag: u64,
) -> Result<MachKnoteDirectWakeWire, Errno> {
    let mut buf =
        MachKnoteDirectWakeWire::new_wake(port_name, sender_qos, msg_bytes, flags, msg_tag)
            .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKNOTE_IOC_POST_WAKE, &mut buf)?;
    assert_eq!(n, MACH_KNOTE_WAKE_WIRE_LEN);
    Ok(MachKnoteDirectWakeWire::decode(&buf).unwrap())
}

#[test]
fn test_m191_01_constants_oids_ioctl_codes_flags_and_predicates() {
    assert_eq!(DEV_MACHKNOTE_PATH, "/dev/machknote");
    assert_eq!(KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID, 272);
    assert_eq!(CTL_KERN_MACH_KQUEUE_PORT_FILT_SUMMARY, 272);
    assert_eq!(KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_NAME, "kern.mach_kqueue_port_filt_summary");
    assert_eq!((MKNOTE_MAX_KNOTES, MKNOTE_QOS_MAX), (64, 63));
    assert_eq!((MKNOTE_RCV_BUF_MIN, MKNOTE_RCV_BUF_MAX), (64, 65_536));
    assert_eq!((MKNOTE_MSG_BYTES_MIN, MKNOTE_MSG_BYTES_MAX), (1, 65_536));
    assert_eq!(MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 1 << 0);
    assert_eq!(MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 1 << 1);
    assert_eq!(MKNOTE_FFLAG_MASK_ALL, 0x03);
    assert_eq!(MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE, 1 << 0);
    assert_eq!((MKNOTE_OP_ATTACH, MKNOTE_OP_DETACH), (1, 2));
    assert_eq!((MACH_KNOTE_ATTACH_WIRE_LEN, MachKnoteAttachWire::SIZE), (48, 48));
    assert_eq!((MACH_KNOTE_WAKE_WIRE_LEN, MachKnoteDirectWakeWire::SIZE), (40, 40));
    assert_eq!((MKNOTE_IOC_ATTACH_DETACH, MKNOTE_IOC_POST_WAKE), (0xC030_4B01, 0xC028_4B02));

    assert!(is_valid_mknote_qos(0) && is_valid_mknote_qos(63) && !is_valid_mknote_qos(64));
    assert!(is_valid_mknote_fflags(0) && is_valid_mknote_fflags(3) && !is_valid_mknote_fflags(4));
    assert!(is_valid_mknote_rcv_buf(0, 0));
    assert!(!is_valid_mknote_rcv_buf(MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 63));
    assert!(is_valid_mknote_rcv_buf(MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 64));
    assert!(is_valid_mknote_rcv_buf(MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 65_536));
    assert!(!is_valid_mknote_rcv_buf(MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 65_537));
    assert!(!is_valid_mknote_msg_bytes(0) && is_valid_mknote_msg_bytes(1));
    assert!(is_valid_mknote_msg_bytes(65_536) && !is_valid_mknote_msg_bytes(65_537));
    assert!(is_valid_mknote_wake_flags(0) && is_valid_mknote_wake_flags(1) && !is_valid_mknote_wake_flags(2));
}

#[test]
fn test_m191_02_attach_48b_and_wake_40b_wire_codecs_exact_byte_offsets() {
    assert_eq!(core::mem::size_of::<MachKnoteAttachWire>(), 48);
    assert_eq!(core::mem::size_of::<MachKnoteDirectWakeWire>(), 40);

    let mut aw = MachKnoteAttachWire::new_attach(
        101,
        0x1234_5678,
        MKNOTE_FFLAG_MACH_RCV_MSG_INLINE | MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER,
        46,
        8192,
    );
    aw.knote_id_in = 77;
    aw.out_knote_id = 12;
    aw.out_active_knotes = 3;
    aw.out_propagated_qos = 46;
    aw.out_reserved = 0xAA55_00FF;

    let araw = aw.encode();
    assert_eq!(araw.len(), 48);
    assert_eq!(&araw[0..4], &MKNOTE_OP_ATTACH.to_le_bytes());
    assert_eq!(&araw[4..8], &101u32.to_le_bytes());
    assert_eq!(&araw[8..12], &0x1234_5678u32.to_le_bytes());
    assert_eq!(&araw[12..16], &0x03u32.to_le_bytes());
    assert_eq!(&araw[16..20], &46u32.to_le_bytes());
    assert_eq!(&araw[20..24], &77u32.to_le_bytes());
    assert_eq!(&araw[24..32], &8192u64.to_le_bytes());
    assert_eq!(&araw[32..36], &12u32.to_le_bytes());
    assert_eq!(&araw[36..40], &3u32.to_le_bytes());
    assert_eq!(&araw[40..44], &46u32.to_le_bytes());
    assert_eq!(&araw[44..48], &0xAA55_00FFu32.to_le_bytes());
    assert_eq!(MachKnoteAttachWire::decode(&araw), Some(aw));
    assert_eq!(MachKnoteAttachWire::decode(&araw[..47]), None);
    assert_eq!(MachKnoteAttachWire::decode(&[]), None);

    let mut ww = MachKnoteDirectWakeWire::new_wake(
        0x1234_5678,
        54,
        2048,
        MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE,
        0xCAFE_BABE_1910_0001,
    );
    ww.out_woken_knotes = 2;
    ww.out_inline_copied = 1;
    ww.out_effective_wake_qos = 54;
    ww.out_direct_rcvs_total = 9;

    let wraw = ww.encode();
    assert_eq!(wraw.len(), 40);
    assert_eq!(&wraw[0..4], &0x1234_5678u32.to_le_bytes());
    assert_eq!(&wraw[4..8], &54u32.to_le_bytes());
    assert_eq!(&wraw[8..12], &2048u32.to_le_bytes());
    assert_eq!(&wraw[12..16], &1u32.to_le_bytes());
    assert_eq!(&wraw[16..24], &0xCAFE_BABE_1910_0001u64.to_le_bytes());
    assert_eq!(&wraw[24..28], &2u32.to_le_bytes());
    assert_eq!(&wraw[28..32], &1u32.to_le_bytes());
    assert_eq!(&wraw[32..36], &54u32.to_le_bytes());
    assert_eq!(&wraw[36..40], &9u32.to_le_bytes());
    assert_eq!(MachKnoteDirectWakeWire::decode(&wraw), Some(ww));
    assert_eq!(MachKnoteDirectWakeWire::decode(&wraw[..39]), None);
    assert_eq!(MachKnoteDirectWakeWire::decode(&[]), None);
}

#[test]
fn test_m191_03_attach_knote_id_allocation_and_max_waiter_qos_propagation_per_port() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let pid = 19110u32;

    let k1 = attach_knote(&sub, pid, NON_ROOT_EUID, 10, 0x7001, 0, 21, 0).unwrap();
    assert_eq!((k1.out_knote_id, k1.out_active_knotes, k1.out_propagated_qos), (1, 1, 21));

    // Higher-QoS waiter (`47`) on `0x7001` raises `out_propagated_qos` to `47`.
    let k2 = attach_knote(
        &sub,
        pid,
        NON_ROOT_EUID,
        11,
        0x7001,
        MKNOTE_FFLAG_MACH_RCV_MSG_INLINE,
        47,
        4096,
    )
    .unwrap();
    assert_eq!((k2.out_knote_id, k2.out_active_knotes, k2.out_propagated_qos), (2, 2, 47));

    // Lower-QoS waiter (`31`) on `0x7001` keeps max propagated QoS at `47`.
    let k3 = attach_knote(&sub, pid, NON_ROOT_EUID, 12, 0x7001, 0, 31, 0).unwrap();
    assert_eq!((k3.out_knote_id, k3.out_active_knotes, k3.out_propagated_qos), (3, 3, 47));

    // Distinct `port_name` (`0x7002`) computes its own isolated `out_propagated_qos` (`18`).
    let k_other = attach_knote(&sub, pid, NON_ROOT_EUID, 13, 0x7002, 0, 18, 0).unwrap();
    assert_eq!((k_other.out_knote_id, k_other.out_active_knotes, k_other.out_propagated_qos), (4, 4, 18));
    assert_eq!((sub.port_propagated_qos(0x7001), sub.port_propagated_qos(0x7002)), (47, 18));
}

#[test]
fn test_m191_04_detach_ownership_guard_eperm_root_override_and_propagated_qos_recompute() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let (owner_pid, other_pid, root_pid) = (19120u32, 19121u32, 1u32);

    assert_eq!(detach_knote(&sub, owner_pid, NON_ROOT_EUID, 0), Err(Errno::Enoent));
    assert_eq!(detach_knote(&sub, owner_pid, NON_ROOT_EUID, 999), Err(Errno::Enoent));

    let k_low = attach_knote(&sub, owner_pid, NON_ROOT_EUID, 1, 0x8001, 0, 24, 0).unwrap();
    let k_high = attach_knote(&sub, owner_pid, NON_ROOT_EUID, 2, 0x8001, 0, 52, 0).unwrap();
    assert_eq!(k_high.out_propagated_qos, 52);

    // Non-owner unprivileged detach fails with `Eperm` and increments `perm_denials`.
    assert_eq!(detach_knote(&sub, other_pid, NON_ROOT_EUID, k_high.out_knote_id), Err(Errno::Eperm));
    assert_eq!((sub.perm_denials_count(), sub.active_knotes_count()), (1, 2));

    // Root (`euid == 0`) cross-PID detach succeeds and drops propagated QoS on `0x8001` from `52` -> `24`.
    let det_high = detach_knote(&sub, root_pid, ROOT_EUID, k_high.out_knote_id).unwrap();
    assert_eq!(
        (det_high.out_knote_id, det_high.out_active_knotes, det_high.out_propagated_qos),
        (k_high.out_knote_id, 1, 24)
    );

    // Owner detach of last knote drops active count and port propagated QoS to `0`.
    let det_low = detach_knote(&sub, owner_pid, NON_ROOT_EUID, k_low.out_knote_id).unwrap();
    assert_eq!((det_low.out_active_knotes, det_low.out_propagated_qos), (0, 0));
    assert_eq!(detach_knote(&sub, owner_pid, NON_ROOT_EUID, k_low.out_knote_id), Err(Errno::Enoent));
}

#[test]
fn test_m191_05_single_consumer_wake_highest_qos_selection_vs_multi_knote_broadcast() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let pid = 19130u32;

    assert_eq!(post_wake(&sub, pid, NON_ROOT_EUID, 0x9000, 31, 128, 0, 1), Err(Errno::Enoent));

    // 1) Broadcast port (`0x9001`): 3 knotes WITHOUT `DISPATCH_SINGLE_CONSUMER` -> all 3 wake!
    let b1 = attach_knote(&sub, pid, NON_ROOT_EUID, 1, 0x9001, 0, 15, 0).unwrap();
    let b2 = attach_knote(&sub, pid, NON_ROOT_EUID, 2, 0x9001, 0, 38, 0).unwrap();
    let b3 = attach_knote(&sub, pid, NON_ROOT_EUID, 3, 0x9001, 0, 27, 0).unwrap();

    let wb = post_wake(&sub, pid, NON_ROOT_EUID, 0x9001, 20, 256, 0, 0xBEEF_0001).unwrap();
    assert_eq!(
        (wb.out_woken_knotes, wb.out_inline_copied, wb.out_effective_wake_qos, sub.single_consumer_wakes_count()),
        (3, 0, 38, 0)
    );
    assert_eq!(sub.knote_snapshot(b1.out_knote_id).unwrap().wake_count, 1);
    assert_eq!(sub.knote_snapshot(b2.out_knote_id).unwrap().wake_count, 1);
    assert_eq!(sub.knote_snapshot(b3.out_knote_id).unwrap().wake_count, 1);

    // 2) Single-consumer port (`0x9002`): 3 knotes WITH `DISPATCH_SINGLE_CONSUMER` (`qos = 19, 49, 33`)
    //    -> ONLY the `qos = 49` knote wakes (`out_woken_knotes = 1`, `single_consumer_wakes == 1`).
    let s_low = attach_knote(&sub, pid, NON_ROOT_EUID, 10, 0x9002, MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 19, 0).unwrap();
    let s_top = attach_knote(
        &sub,
        pid,
        NON_ROOT_EUID,
        11,
        0x9002,
        MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER | MKNOTE_FFLAG_MACH_RCV_MSG_INLINE,
        49,
        1024,
    )
    .unwrap();
    let s_mid = attach_knote(&sub, pid, NON_ROOT_EUID, 12, 0x9002, MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 33, 0).unwrap();

    let ws = post_wake(&sub, pid, NON_ROOT_EUID, 0x9002, 25, 512, 0, 0xBEEF_0002).unwrap();
    assert_eq!(
        (ws.out_woken_knotes, ws.out_inline_copied, ws.out_effective_wake_qos, ws.out_direct_rcvs_total, sub.single_consumer_wakes_count()),
        (1, 1, 49, 1, 1)
    );
    assert_eq!(sub.knote_snapshot(s_low.out_knote_id).unwrap().wake_count, 0);
    assert_eq!(sub.knote_snapshot(s_mid.out_knote_id).unwrap().wake_count, 0);
    let top_snap = sub.knote_snapshot(s_top.out_knote_id).unwrap();
    assert_eq!((top_snap.wake_count, top_snap.last_msg_tag), (1, 0xBEEF_0002));
}
