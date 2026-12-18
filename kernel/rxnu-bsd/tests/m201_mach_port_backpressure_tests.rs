//! Stage M201 (`v39.1.0`, Phase XLI) — External Host Integration Tests (Part 1: Constants,
//! `MachPortQlimConfigWire` `48B` & `MachPortSendThrottleWire` `40B` Codecs, Port Lifecycle &
//! Privilege Guards, Per-Sender Token-Bucket Quota Isolation, Full-Queue Turnstile QoS Priority,
//! and Starvation-Guard Aging Promotion).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_backpressure::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn config_port(
    sub: &MachPortBackpressureSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    req: MachPortQlimConfigWire,
) -> Result<MachPortQlimConfigWire, Errno> {
    let mut buf = req.encode();
    let n = sub.ioctl(caller_pid, caller_euid, MQLIM_IOC_CONFIG_PORT, &mut buf)?;
    assert_eq!(n, MACH_PORT_QLIM_CONFIG_WIRE_LEN);
    Ok(MachPortQlimConfigWire::decode(&buf).unwrap())
}

#[allow(clippy::too_many_arguments)]
fn send_arbitrate(
    sub: &MachPortBackpressureSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    port_id: u32,
    sender_tid: u32,
    send_flags: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
) -> Result<MachPortSendThrottleWire, Errno> {
    let mut buf = MachPortSendThrottleWire::new_send(
        port_id,
        sender_tid,
        send_flags,
        qos_tier,
        rel_prio,
        msg_bytes,
        msg_tag,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut buf)?;
    assert_eq!(n, MACH_PORT_SEND_THROTTLE_WIRE_LEN);
    Ok(MachPortSendThrottleWire::decode(&buf).unwrap())
}

#[test]
fn test_m201_01_constants_oids_ioctl_codes_flags_verdicts_and_predicates() {
    assert_eq!(DEV_MACHQLIM_PATH, "/dev/machqlim");
    assert_eq!(KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID, 282);
    assert_eq!(CTL_KERN_MACH_PORT_BACKPRESSURE_SUMMARY, 282);
    assert_eq!(
        KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME,
        "kern.mach_port_backpressure_summary"
    );
    assert_eq!(
        SYSCTL_KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME,
        "kern.mach_port_backpressure_summary"
    );
    assert_eq!((MPL_QLIMIT_MIN, MPL_QLIMIT_DEFAULT, MPL_QLIMIT_MAX), (1, 5, 64));
    assert_eq!((MQLIM_MAX_PORTS, MQLIM_MAX_WAITERS_PER_PORT), (64, 64));
    assert_eq!(
        (MQLIM_OP_CREATE_PORT, MQLIM_OP_DEQUEUE_WAKE, MQLIM_OP_DESTROY_PORT),
        (1, 2, 3)
    );
    assert_eq!(
        (MQLIM_SEND_NONBLOCK, MQLIM_SEND_WAIT_TURNSTILE, MQLIM_SEND_ALWAYS_PRIV),
        (1 << 0, 1 << 1, 1 << 2)
    );
    assert_eq!(MQLIM_SEND_FLAGS_ALL_MASK, 0x07);
    assert_eq!(
        (MQLIM_VERDICT_ENQUEUED, MQLIM_VERDICT_PARKED_TURNSTILE, MQLIM_VERDICT_BYPASS_ENQUEUED),
        (1, 2, 3)
    );
    assert_eq!(
        (MACH_PORT_QLIM_CONFIG_WIRE_LEN, MACH_PORT_SEND_THROTTLE_WIRE_LEN),
        (48, 40)
    );
    assert_eq!(
        (MQLIM_IOC_CONFIG_PORT, MQLIM_IOC_ENQUEUE_ARBITRATE),
        (0xC030_5101, 0xC028_5102)
    );

    assert!(!is_valid_mqlim_caps(0, 1) && !is_valid_mqlim_caps(65, 1));
    assert!(!is_valid_mqlim_caps(5, 0) && !is_valid_mqlim_caps(5, 6));
    assert!(is_valid_mqlim_caps(1, 1) && is_valid_mqlim_caps(64, 64) && is_valid_mqlim_caps(5, 2));
    assert!(!is_valid_mqlim_qos_tier(0) && is_valid_mqlim_qos_tier(1) && is_valid_mqlim_qos_tier(6) && !is_valid_mqlim_qos_tier(7));
    assert!(is_valid_mqlim_send_flags(0) && is_valid_mqlim_send_flags(7) && !is_valid_mqlim_send_flags(8));
    assert!(!is_valid_mqlim_config_op(0) && is_valid_mqlim_config_op(1) && is_valid_mqlim_config_op(3) && !is_valid_mqlim_config_op(4));
    assert_eq!(effective_turnstile_waiter_qos(1, 7), 1);
    assert_eq!(effective_turnstile_waiter_qos(1, 8), 2);
    assert_eq!(effective_turnstile_waiter_qos(5, 32), 6);
}

#[test]
fn test_m201_02_config_port_48b_and_send_throttle_40b_wire_codecs_exact_byte_offsets() {
    assert_eq!(core::mem::size_of::<MachPortQlimConfigWire>(), 48);
    assert_eq!(core::mem::size_of::<MachPortSendThrottleWire>(), 40);

    let mut cfg = MachPortQlimConfigWire::new_create_port(0x2010, 16, 4, 0x1122_3344_5566_7788);
    cfg.reserved0 = 0xA5A5_0000;
    cfg.out_queued_msgs = 7;
    cfg.out_parked_waiters = 3;
    cfg.out_woken_sender_tid = 909;
    cfg.out_inherited_qos = 5;
    cfg.out_wake_promotions = 42;

    let raw_cfg = cfg.encode();
    assert_eq!(raw_cfg.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_cfg[0..4].try_into().unwrap()), MQLIM_OP_CREATE_PORT);
    assert_eq!(u32::from_le_bytes(raw_cfg[4..8].try_into().unwrap()), 0x2010);
    assert_eq!(u16::from_le_bytes(raw_cfg[8..10].try_into().unwrap()), 16);
    assert_eq!(u16::from_le_bytes(raw_cfg[10..12].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw_cfg[12..16].try_into().unwrap()), 0xA5A5_0000);
    assert_eq!(u64::from_le_bytes(raw_cfg[16..24].try_into().unwrap()), 0x1122_3344_5566_7788);
    assert_eq!(u32::from_le_bytes(raw_cfg[24..28].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(raw_cfg[28..32].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw_cfg[32..36].try_into().unwrap()), 909);
    assert_eq!(u32::from_le_bytes(raw_cfg[36..40].try_into().unwrap()), 5);
    assert_eq!(u64::from_le_bytes(raw_cfg[40..48].try_into().unwrap()), 42);
    assert_eq!(MachPortQlimConfigWire::decode(&raw_cfg), Some(cfg));
    assert_eq!(MachPortQlimConfigWire::decode(&raw_cfg[..47]), None);

    let mut snd = MachPortSendThrottleWire::new_send(
        0x2010,
        777,
        MQLIM_SEND_WAIT_TURNSTILE,
        5,
        14,
        1024,
        0xDEAD_BEEF_0201_3910,
    );
    snd.out_verdict = MQLIM_VERDICT_PARKED_TURNSTILE;
    snd.out_queued_msgs = 16;
    snd.out_sender_inflight = 2;
    snd.out_inherited_qos = 5;

    let raw_snd = snd.encode();
    assert_eq!(raw_snd.len(), 40);
    assert_eq!(u32::from_le_bytes(raw_snd[0..4].try_into().unwrap()), 0x2010);
    assert_eq!(u32::from_le_bytes(raw_snd[4..8].try_into().unwrap()), 777);
    assert_eq!(u32::from_le_bytes(raw_snd[8..12].try_into().unwrap()), MQLIM_SEND_WAIT_TURNSTILE);
    assert_eq!((raw_snd[12], raw_snd[13]), (5, 14));
    assert_eq!(u16::from_le_bytes(raw_snd[14..16].try_into().unwrap()), 1024);
    assert_eq!(u64::from_le_bytes(raw_snd[16..24].try_into().unwrap()), 0xDEAD_BEEF_0201_3910);
    assert_eq!(u32::from_le_bytes(raw_snd[24..28].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw_snd[28..32].try_into().unwrap()), 16);
    assert_eq!(u32::from_le_bytes(raw_snd[32..36].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw_snd[36..40].try_into().unwrap()), 5);
    assert_eq!(MachPortSendThrottleWire::decode(&raw_snd), Some(snd));
    assert_eq!(MachPortSendThrottleWire::decode(&raw_snd[..39]), None);
}

#[test]
fn test_m201_03_create_update_destroy_port_lifecycle_and_owner_vs_root_eperm_guards() {
    let sub = MachPortBackpressureSubsystem::new();
    let (owner_pid, intruder_pid, root_pid) = (20103u32, 20104u32, 1u32);

    config_port(
        &sub,
        owner_pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(300, MPL_QLIMIT_DEFAULT, 2, 0xAA01),
    )
    .unwrap();
    assert_eq!(sub.active_ports_count(), 1);
    assert_eq!(sub.port_snapshot(300).unwrap().qlimit, 5);

    // Dequeue on empty port returns `Eagain` for owner, `Eperm` + `perm_denials` for intruder.
    assert_eq!(
        config_port(&sub, owner_pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(300)),
        Err(Errno::Eagain)
    );
    assert_eq!(
        config_port(&sub, intruder_pid, 502, MachPortQlimConfigWire::new_dequeue_wake(300)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        config_port(
            &sub,
            intruder_pid,
            502,
            MachPortQlimConfigWire::new_create_port(300, 8, 4, 0xBB02),
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        config_port(&sub, intruder_pid, 502, MachPortQlimConfigWire::new_destroy_port(300)),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 3);

    // Owner and root can update port limits in-place without increasing `active_ports`.
    config_port(
        &sub,
        owner_pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(300, 10, 4, 0xCC03),
    )
    .unwrap();
    assert_eq!((sub.active_ports_count(), sub.port_snapshot(300).unwrap().qlimit), (1, 10));

    config_port(
        &sub,
        root_pid,
        ROOT_EUID,
        MachPortQlimConfigWire::new_destroy_port(300),
    )
    .unwrap();
    assert_eq!(sub.active_ports_count(), 0);
    assert_eq!(
        config_port(&sub, owner_pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_destroy_port(300)),
        Err(Errno::Enoent)
    );
}

#[test]
fn test_m201_04_per_sender_token_bucket_backpressure_noisy_neighbor_isolation_and_token_replenish() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20105u32;

    config_port(
        &sub,
        pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(400, 5, 2, 0),
    )
    .unwrap();

    // Noisy sender `tid = 10` consumes its 2-token budget (`1/5`, `2/5`).
    let s1 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 10, MQLIM_SEND_NONBLOCK, 3, 0, 128, 1).unwrap();
    let s2 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 10, MQLIM_SEND_NONBLOCK, 3, 0, 128, 2).unwrap();
    assert_eq!((s1.out_verdict, s1.out_queued_msgs, s1.out_sender_inflight), (MQLIM_VERDICT_ENQUEUED, 1, 1));
    assert_eq!((s2.out_verdict, s2.out_queued_msgs, s2.out_sender_inflight), (MQLIM_VERDICT_ENQUEUED, 2, 2));

    // 3rd burst message from `tid = 10` throttles (`Eagain`) even though 3 of 5 port slots remain free!
    assert_eq!(
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 10, MQLIM_SEND_NONBLOCK, 3, 0, 128, 3),
        Err(Errno::Eagain)
    );
    assert_eq!(sub.sender_quota_throttles_count(), 1);

    // Independent senders `tid = 20` and `tid = 30` remain completely unblocked!
    let p20 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 20, MQLIM_SEND_NONBLOCK, 4, 0, 64, 4).unwrap();
    let p30 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 30, MQLIM_SEND_NONBLOCK, 5, 0, 64, 5).unwrap();
    assert_eq!((p20.out_queued_msgs, p20.out_sender_inflight), (3, 1));
    assert_eq!((p30.out_queued_msgs, p30.out_sender_inflight), (4, 1));

    // Dequeuing front message (from `tid = 10`) replenishes 1 token for `tid = 10` (`inflight: 2 -> 1`).
    let deq = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(400)).unwrap();
    assert_eq!((deq.out_queued_msgs, deq.out_woken_sender_tid), (3, 0));

    let s_repl = send_arbitrate(&sub, pid, NON_ROOT_EUID, 400, 10, MQLIM_SEND_NONBLOCK, 3, 0, 128, 6).unwrap();
    assert_eq!((s_repl.out_verdict, s_repl.out_queued_msgs, s_repl.out_sender_inflight), (MQLIM_VERDICT_ENQUEUED, 4, 2));
}

#[test]
fn test_m201_05_full_queue_nonblock_eagain_vs_turnstile_wait_qos_priority_and_rel_prio_fifo_tiebreak() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20106u32;

    config_port(
        &sub,
        pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(500, 2, 2, 0),
    )
    .unwrap();

    send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 1, MQLIM_SEND_NONBLOCK, 2, 0, 64, 1).unwrap();
    send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 2, MQLIM_SEND_NONBLOCK, 2, 0, 64, 2).unwrap();

    // Full queue (`2/2`): `MQLIM_SEND_NONBLOCK` throttles with `Eagain`.
    assert_eq!(
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 3, MQLIM_SEND_NONBLOCK, 4, 0, 64, 3),
        Err(Errno::Eagain)
    );
    assert_eq!(sub.sender_quota_throttles_count(), 1);

    // Park 4 Turnstile waiters with varying `(qos_tier, rel_prio)` and equal-priority FIFO tie:
    // - tid 301: (qos=2, rel=5)
    // - tid 302: (qos=5, rel=4)
    // - tid 303: (qos=5, rel=12) [1st at (5, 12)]
    // - tid 304: (qos=5, rel=12) [2nd at (5, 12)]
    let w1 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 301, MQLIM_SEND_WAIT_TURNSTILE, 2, 5, 64, 301).unwrap();
    assert_eq!((w1.out_verdict, w1.out_inherited_qos), (MQLIM_VERDICT_PARKED_TURNSTILE, 2));

    let w2 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 302, MQLIM_SEND_WAIT_TURNSTILE, 5, 4, 64, 302).unwrap();
    assert_eq!((w2.out_verdict, w2.out_inherited_qos), (MQLIM_VERDICT_PARKED_TURNSTILE, 5));

    let w3 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 303, MQLIM_SEND_WAIT_TURNSTILE, 5, 12, 64, 303).unwrap();
    let w4 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 500, 304, MQLIM_SEND_WAIT_TURNSTILE, 5, 12, 64, 304).unwrap();
    assert_eq!((w3.out_inherited_qos, w4.out_inherited_qos), (5, 5));
    assert_eq!(sub.port_waiter_snapshots(500).unwrap().len(), 4);

    // Dequeue 4 times: wakes 303 -> 304 -> 302 -> 301, de-boosting `inherited_qos` 5 -> 5 -> 2 -> 0!
    let d1 = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(500)).unwrap();
    assert_eq!((d1.out_woken_sender_tid, d1.out_parked_waiters, d1.out_inherited_qos, d1.out_wake_promotions), (303, 3, 5, 1));

    let d2 = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(500)).unwrap();
    assert_eq!((d2.out_woken_sender_tid, d2.out_parked_waiters, d2.out_inherited_qos, d2.out_wake_promotions), (304, 2, 5, 2));

    let d3 = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(500)).unwrap();
    assert_eq!((d3.out_woken_sender_tid, d3.out_parked_waiters, d3.out_inherited_qos, d3.out_wake_promotions), (302, 1, 2, 3));

    let d4 = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(500)).unwrap();
    assert_eq!((d4.out_woken_sender_tid, d4.out_parked_waiters, d4.out_inherited_qos, d4.out_wake_promotions), (301, 0, 0, 4));
}

#[test]
fn test_m201_06_turnstile_starvation_guard_aging_promotes_bypassed_background_waiter() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20107u32;

    config_port(
        &sub,
        pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(600, 1, 1, 0),
    )
    .unwrap();
    send_arbitrate(&sub, pid, NON_ROOT_EUID, 600, 1, MQLIM_SEND_NONBLOCK, 3, 0, 32, 1).unwrap();

    // Park a Background sender (`tid = 900`, `qos_tier = 1`, `rel_prio = 20`).
    send_arbitrate(&sub, pid, NON_ROOT_EUID, 600, 900, MQLIM_SEND_WAIT_TURNSTILE, 1, 20, 32, 900).unwrap();

    // Across 8 wake rounds, higher-tier `qos_tier = 2, rel_prio = 0` senders arrive and win while `tid = 900` ages.
    for round in 0..MQLIM_STARVATION_AGE_THRESHOLD {
        let hi_tid = 1000 + round;
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 600, hi_tid, MQLIM_SEND_WAIT_TURNSTILE, 2, 0, 32, hi_tid as u64).unwrap();
        let d = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(600)).unwrap();
        assert_eq!(d.out_woken_sender_tid, hi_tid);
    }

    // After 8 bypassed rounds, `tid = 900` has `effective_qos_tier == 2` (`rel_prio == 20 > 0`),
    // beating a newly arriving `qos_tier = 2, rel_prio = 0` sender (`tid = 1999`)!
    send_arbitrate(&sub, pid, NON_ROOT_EUID, 600, 1999, MQLIM_SEND_WAIT_TURNSTILE, 2, 0, 32, 1999).unwrap();
    let promoted_starved =
        config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(600)).unwrap();
    assert_eq!(promoted_starved.out_woken_sender_tid, 900);
}
