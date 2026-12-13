//! Stage M201 (`v39.1.0`, Phase XLI) — External Host Integration Tests for Darwin 24.2
//! Mach `MACH_PORT_QLIMIT_MAX` Per-Sender Token-Bucket Backpressure, Full-Queue Turnstile
//! QoS Priority Wait Queue & Starvation Guard (`/dev/machqlim`, `MachPortQlimConfigWire`
//! `48B` & `MachPortSendThrottleWire` `40B` Codecs, Per-Sender Quota `Eagain` Isolation &
//! Token Replenishment, Full-Queue Turnstile `(qos_tier, rel_prio, FIFO)` Promotion &
//! Dynamic `inherited_qos` De-Boost, Starvation-Guard Aging Promotion, `MACH_SEND_ALWAYS`
//! `MQLIM_SEND_ALWAYS_PRIV` `euid == 0` Bypass, `bin-machqlimctl` Protocol Replay, 64-Port
//! `Enomem` Capacity, `on_process_exit` Port & Cross-Port Waiter Reaping, User-VM
//! `ioctl_dev_machqlim`, `sysctl [1, 282]` `kern.mach_port_backpressure_summary`, and
//! 8-Thread Concurrent Stress).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_backpressure::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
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

#[test]
fn test_m201_07_mach_send_always_priv_root_bypass_and_non_root_eperm_denial() {
    let sub = MachPortBackpressureSubsystem::new();
    let (user_pid, root_pid) = (20108u32, 1u32);

    config_port(
        &sub,
        user_pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(700, 1, 1, 0),
    )
    .unwrap();
    send_arbitrate(&sub, user_pid, NON_ROOT_EUID, 700, 50, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1).unwrap();

    // Non-root `MQLIM_SEND_ALWAYS_PRIV` is rejected with `Errno::Eperm` + `perm_denials += 1`.
    assert_eq!(
        send_arbitrate(&sub, user_pid, NON_ROOT_EUID, 700, 50, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 2),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.perm_denials_count(), sub.port_snapshot(700).unwrap().queued_msgs), (1, 1));

    // Root `MQLIM_SEND_ALWAYS_PRIV` bypasses BOTH `qlimit = 1` and `per_sender_cap = 1`.
    let bypass =
        send_arbitrate(&sub, root_pid, ROOT_EUID, 700, 50, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 3).unwrap();
    assert_eq!(
        (bypass.out_verdict, bypass.out_queued_msgs, bypass.out_sender_inflight),
        (MQLIM_VERDICT_BYPASS_ENQUEUED, 2, 2)
    );
    assert!(sub.port_queued_snapshots(700).unwrap()[1].bypass_quota);
}

#[test]
fn test_m201_08_bin_machqlimctl_exact_end_to_end_protocol_replay() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20109u32;

    config_port(
        &sub,
        pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(201, 2, 1, 0xCAFE_0201),
    )
    .unwrap();

    let m1 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 101, MQLIM_SEND_NONBLOCK, 3, 0, 64, 0x20101).unwrap();
    assert_eq!(m1.out_verdict, MQLIM_VERDICT_ENQUEUED);

    assert_eq!(
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 101, MQLIM_SEND_NONBLOCK, 3, 0, 64, 0x20101),
        Err(Errno::Eagain)
    );

    let m2 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 102, MQLIM_SEND_NONBLOCK, 4, 0, 64, 0x20102).unwrap();
    assert_eq!((m2.out_verdict, m2.out_queued_msgs), (MQLIM_VERDICT_ENQUEUED, 2));

    let park =
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 103, MQLIM_SEND_WAIT_TURNSTILE, 6, 10, 64, 0x20103).unwrap();
    assert_eq!(
        (park.out_verdict, park.out_inherited_qos),
        (MQLIM_VERDICT_PARKED_TURNSTILE, 6)
    );

    let deq = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(201)).unwrap();
    assert_eq!(deq.out_woken_sender_tid, 103);

    config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_destroy_port(201)).unwrap();
    assert_eq!(
        sub.format_summary(),
        "active_ports=0 messages_enqueued=3 sender_quota_throttles=1 turnstile_wake_promotions=1 perm_denials=0"
    );
}

#[test]
fn test_m201_09_input_validation_einval_enoent_enotty_matrix() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20110u32;

    assert_eq!(config_port(&sub, 0, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 2, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(0, 5, 2, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 0, 0, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 65, 1, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 0, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 6, 0)), Err(Errno::Einval));

    let mut bad_op = MachPortQlimConfigWire::zeroed();
    bad_op.op = 99;
    bad_op.port_id = 1;
    assert_eq!(config_port(&sub, pid, ROOT_EUID, bad_op), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(999)), Err(Errno::Enoent));

    assert_eq!(send_arbitrate(&sub, 0, ROOT_EUID, 1, 1, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 0, 1, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 0, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0x08, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0, 0, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0, 7, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 999, 1, 0, 3, 0, 64, 0), Err(Errno::Enoent));

    let mut short_cfg = [0u8; 47];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MQLIM_IOC_CONFIG_PORT, &mut short_cfg), Err(Errno::Einval));
    let mut short_snd = [0u8; 39];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut short_snd), Err(Errno::Einval));
    let mut full = [0u8; 48];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));

    assert_eq!((sub.perm_denials_count(), sub.sender_quota_throttles_count()), (0, 0));
}

#[test]
fn test_m201_10_64_port_enomem_capacity_and_on_process_exit_port_and_waiter_reaping() {
    let sub = MachPortBackpressureSubsystem::new();
    let (pid_a, pid_b, pid_c) = (20120u32, 20121u32, 20122u32);

    for p in 1..=40u32 {
        config_port(&sub, pid_a, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(p, 1, 1, 0)).unwrap();
    }
    for p in 41..=(MQLIM_MAX_PORTS as u32) {
        config_port(&sub, pid_b, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(p, 1, 1, 0)).unwrap();
    }
    assert_eq!(sub.active_ports_count(), MQLIM_MAX_PORTS);
    assert_eq!(
        config_port(&sub, pid_a, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(999, 1, 1, 0)),
        Err(Errno::Enomem)
    );

    // Fill `pid_b`'s port 41 (`qlimit = 1`) and park both a `pid_a` (`qos = 6`) waiter and `pid_c` (`qos = 3`) waiter.
    send_arbitrate(&sub, pid_b, NON_ROOT_EUID, 41, 1, MQLIM_SEND_NONBLOCK, 2, 0, 32, 1).unwrap();
    send_arbitrate(&sub, pid_a, NON_ROOT_EUID, 41, 801, MQLIM_SEND_WAIT_TURNSTILE, 6, 0, 32, 2).unwrap();
    send_arbitrate(&sub, pid_c, NON_ROOT_EUID, 41, 802, MQLIM_SEND_WAIT_TURNSTILE, 3, 0, 32, 3).unwrap();
    assert_eq!(sub.port_snapshot(41).unwrap().inherited_qos, 6);

    sub.on_process_exit(0);
    assert_eq!(sub.active_ports_count(), 64);

    // `pid_a` exiting reaps its 40 ports AND purges its parked `qos = 6` waiter from port 41, de-boosting port 41 to `3`!
    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_ports_count(), 24);
    let snap41 = sub.port_snapshot(41).unwrap();
    assert_eq!((snap41.parked_waiters, snap41.inherited_qos), (1, 3));

    let d = config_port(&sub, pid_b, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(41)).unwrap();
    assert_eq!(d.out_woken_sender_tid, 802);
}

#[test]
fn test_m201_11_ioctl_dev_machqlim_user_vm_read_at_poll_and_sysctl_282_summary() {
    GLOBAL_MACH_PORT_BACKPRESSURE.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.format_summary(),
        "active_ports=0 messages_enqueued=0 sender_quota_throttles=0 turnstile_wake_promotions=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(20130, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(20131, ROOT_EUID, Arc::clone(&vfs), false);
    let u_va = map_user_rw(&user_proc, 0x5100_0000, 4096);
    let r_va = map_user_rw(&root_proc, 0x5100_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(0xCAFE_BABE, u_va, &user_proc),
        Err(Errno::Enotty)
    );

    // Create port 88 (`qlimit = 2`, `per_sender_cap = 1`) via user VM.
    let c = MachPortQlimConfigWire::new_create_port(88, 2, 1, 0x201);
    user_proc.task.vm.lock().write_user_bytes(u_va, &c.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, u_va, &user_proc), Ok(0));

    // Enqueue 1 (`tid = 1`), burst throttle (`Eagain`), unprivileged `SEND_ALWAYS_PRIV` (`Eperm`), enqueue 2 (`tid = 2`).
    let e1 = MachPortSendThrottleWire::new_send(88, 1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1);
    user_proc.task.vm.lock().write_user_bytes(u_va, &e1.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc),
        Err(Errno::Eagain)
    );

    let unpriv_bypass = MachPortSendThrottleWire::new_send(88, 1, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 2);
    user_proc.task.vm.lock().write_user_bytes(u_va, &unpriv_bypass.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc),
        Err(Errno::Eperm)
    );

    let e2 = MachPortSendThrottleWire::new_send(88, 2, MQLIM_SEND_NONBLOCK, 4, 0, 64, 3);
    user_proc.task.vm.lock().write_user_bytes(u_va, &e2.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));

    // Park `tid = 3` (`qos = 5`) on full queue, dequeue + wake `tid = 3`, then root `SEND_ALWAYS_PRIV`.
    let park = MachPortSendThrottleWire::new_send(88, 3, MQLIM_SEND_WAIT_TURNSTILE, 5, 9, 64, 4);
    user_proc.task.vm.lock().write_user_bytes(u_va, &park.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));

    let dw = MachPortQlimConfigWire::new_dequeue_wake(88);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &dw.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, u_va + 0x80, &user_proc),
        Ok(0)
    );
    let dw_out = MachPortQlimConfigWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(u_va + 0x80, 48).unwrap(),
    )
    .unwrap();
    assert_eq!(dw_out.out_woken_sender_tid, 3);

    let root_bypass = MachPortSendThrottleWire::new_send(88, 9, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 5);
    root_proc.task.vm.lock().write_user_bytes(r_va, &root_bypass.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, r_va, &root_proc),
        Ok(0)
    );

    let expected =
        "active_ports=1 messages_enqueued=4 sender_quota_throttles=1 turnstile_wake_promotions=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.telemetry_summary(), expected);

    let status = GLOBAL_MACH_PORT_BACKPRESSURE.format_status();
    assert!(status.contains(DEV_MACHQLIM_PATH) && status.contains("282") && status.contains(expected));
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.poll_readiness(), (status.len(), true));

    let mut rbuf = [0u8; 256];
    let n1 = GLOBAL_MACH_PORT_BACKPRESSURE.read_at(0, &mut rbuf[..22]).unwrap();
    let n2 = GLOBAL_MACH_PORT_BACKPRESSURE.read_at(22, &mut rbuf[22..]).unwrap();
    assert_eq!(&rbuf[..n1 + n2], status.as_bytes());
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_PORT_BACKPRESSURE.reset_for_test();
}

#[test]
fn test_m201_12_multithreaded_concurrent_backpressure_and_turnstile_wake_stress() {
    let sub = Arc::new(MachPortBackpressureSubsystem::new());
    let mut workers = Vec::new();

    for tid in 0..8u32 {
        let sub_cl = Arc::clone(&sub);
        workers.push(thread::spawn(move || {
            let pid = 21_000 + tid;
            let port_id = 900 + tid;
            config_port(
                &sub_cl,
                pid,
                NON_ROOT_EUID,
                MachPortQlimConfigWire::new_create_port(port_id, 2, 1, tid as u64),
            )
            .unwrap();

            for iter in 0..20u32 {
                let s1 = 100 + iter * 3;
                let s2 = s1 + 1;
                let s3 = s1 + 2;
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1).unwrap();
                assert_eq!(
                    send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 2),
                    Err(Errno::Eagain)
                );
                assert_eq!(
                    send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 3),
                    Err(Errno::Eperm)
                );
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s2, MQLIM_SEND_NONBLOCK, 4, 0, 64, 4).unwrap();
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s3, MQLIM_SEND_WAIT_TURNSTILE, 6, 8, 64, 5).unwrap();

                let d1 = config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
                assert_eq!(d1.out_woken_sender_tid, s3);
                config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
                config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
            }
        }));
    }

    for w in workers {
        w.join().unwrap();
    }

    assert_eq!(
        sub.format_summary(),
        "active_ports=8 messages_enqueued=480 sender_quota_throttles=160 turnstile_wake_promotions=160 perm_denials=160"
    );
}
