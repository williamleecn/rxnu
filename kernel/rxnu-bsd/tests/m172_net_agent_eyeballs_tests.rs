//! Stage M172 (`v33.2.0`, Phase XXXV) — External Host Integration Tests (Part 1: Constants,
//! `NetAgentControlWire` `48B` & `HappyEyeballsRaceWire` `40B` Codecs, Privilege Enforcement,
//! On-Demand `0 -> 1` Assertion Trigger Activation, Anti-Spoof PID Ownership, and 32-Agent Capacity).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_agent_eyeballs::*;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn sample_uuid(seed: u8) -> [u8; 16] {
    let mut uuid = [0u8; 16];
    for (idx, b) in uuid.iter_mut().enumerate() {
        *b = seed.wrapping_add(idx as u8).max(1);
    }
    uuid
}

#[test]
fn test_m172_01_netagent_and_happy_eyeballs_v2_constants_and_ioctl_codes() {
    assert_eq!(DEV_NETAGENT_PATH, "/dev/netagent");
    assert_eq!(KERN_NET_AGENT_EYEBALLS_SUMMARY_OID, 253);
    assert_eq!(CTL_KERN_NET_AGENT_EYEBALLS_SUMMARY, 253);
    assert_eq!(
        KERN_NET_AGENT_EYEBALLS_SUMMARY_NAME,
        "kern.net_agent_eyeballs_summary"
    );
    assert_eq!(NETAGENT_CONTROL_NAME, "com.apple.net.netagent");
    assert_eq!(NETAGENT_MAX_AGENTS, 32);
    assert_eq!(
        (
            NETAGENT_MSG_REGISTER,
            NETAGENT_MSG_UNREGISTER,
            NETAGENT_MSG_ASSERT,
            NETAGENT_MSG_UNASSERT,
        ),
        (1, 2, 3, 4)
    );
    assert_eq!(
        (
            NETAGENT_FLAG_REGISTERED,
            NETAGENT_FLAG_ACTIVE,
            NETAGENT_FLAG_KERNEL_ACTIVATED,
            NETAGENT_FLAG_USER_ACTIVATED,
            NETAGENT_FLAG_VOLUNTARY,
            NETAGENT_FLAG_NEXUS_PROVIDER,
            NETAGENT_FLAGS_VALID_MASK,
        ),
        (1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 5, 0x3F)
    );
    assert_eq!(
        (
            HEV2_RESOLUTION_DELAY_US,
            HEV2_CONN_ATTEMPT_DELAY_US,
            HEV2_MAX_DELAY_BUDGET_US,
        ),
        (50_000, 250_000, 2_000_000)
    );
    assert_eq!(
        (HEV2_WINNER_AF_INET6, HEV2_WINNER_AF_INET, HEV2_WINNER_CLAT46),
        (30, 2, 46)
    );
    assert_eq!(
        (NETAGENT_CONTROL_WIRE_LEN, HAPPY_EYEBALLS_WIRE_LEN),
        (48, 40)
    );
    assert_eq!(
        (NAGENT_IOC_CONTROL, NAGENT_IOC_EYEBALLS_RACE),
        (0xC030_4101, 0xC028_4102)
    );
    assert!(
        GLOBAL_NET_AGENT_EYEBALLS
            .format_sysctl_summary()
            .contains("active_agents=")
    );
}

#[test]
fn test_m172_02_netagent_control_48b_and_eyeballs_race_40b_wire_codecs() {
    assert_eq!(
        (
            NetAgentControlWire::SIZE,
            core::mem::size_of::<NetAgentControlWire>(),
        ),
        (48, 48)
    );
    assert_eq!(
        (
            HappyEyeballsRaceWire::SIZE,
            core::mem::size_of::<HappyEyeballsRaceWire>(),
        ),
        (40, 40)
    );

    let uuid = sample_uuid(0x21);
    let mut ctrl = NetAgentControlWire::new_register(
        NETAGENT_FLAG_VOLUNTARY | NETAGENT_FLAG_NEXUS_PROVIDER,
        3,
        uuid,
    );
    ctrl.agent_id = 7;
    ctrl.out_effective_flags =
        NETAGENT_FLAG_REGISTERED | NETAGENT_FLAG_VOLUNTARY | NETAGENT_FLAG_NEXUS_PROVIDER;
    ctrl.out_assert_count = 2;
    ctrl.out_triggers = 1;
    ctrl.reserved = 0;

    let ctrl_raw = ctrl.encode();
    assert_eq!(&ctrl_raw[0..4], &NETAGENT_MSG_REGISTER.to_le_bytes());
    assert_eq!(&ctrl_raw[4..8], &7u32.to_le_bytes());
    assert_eq!(
        &ctrl_raw[8..12],
        &(NETAGENT_FLAG_VOLUNTARY | NETAGENT_FLAG_NEXUS_PROVIDER).to_le_bytes()
    );
    assert_eq!(&ctrl_raw[12..16], &3u32.to_le_bytes());
    assert_eq!(&ctrl_raw[16..32], &uuid);
    assert_eq!(
        &ctrl_raw[32..36],
        &ctrl.out_effective_flags.to_le_bytes()
    );
    assert_eq!(&ctrl_raw[36..40], &2u32.to_le_bytes());
    assert_eq!(&ctrl_raw[40..44], &1u32.to_le_bytes());
    assert_eq!(&ctrl_raw[44..48], &0u32.to_le_bytes());
    assert_eq!(NetAgentControlWire::decode(&ctrl_raw), Some(ctrl));
    assert_eq!(NetAgentControlWire::decode(&ctrl_raw[..47]), None);

    let mut race = HappyEyeballsRaceWire::new_race(2, 1, 45_000, 30_000, 1, 1, 0, 250_000);
    race.out_winner_family = HEV2_WINNER_AF_INET6;
    race.out_winner_if_index = 2;
    race.out_effective_latency_us = 45_000;
    race.out_v4_fallback_used = 0;

    let race_raw = race.encode();
    assert_eq!(&race_raw[0..4], &2u32.to_le_bytes());
    assert_eq!(&race_raw[4..8], &1u32.to_le_bytes());
    assert_eq!(&race_raw[8..12], &45_000u32.to_le_bytes());
    assert_eq!(&race_raw[12..16], &30_000u32.to_le_bytes());
    assert_eq!(
        (race_raw[16], race_raw[17], race_raw[18], race_raw[19]),
        (1, 1, 0, 0)
    );
    assert_eq!(&race_raw[20..24], &250_000u32.to_le_bytes());
    assert_eq!(&race_raw[24..28], &HEV2_WINNER_AF_INET6.to_le_bytes());
    assert_eq!(&race_raw[28..32], &2u32.to_le_bytes());
    assert_eq!(&race_raw[32..36], &45_000u32.to_le_bytes());
    assert_eq!(&race_raw[36..40], &0u32.to_le_bytes());
    assert_eq!(HappyEyeballsRaceWire::decode(&race_raw), Some(race));
    assert_eq!(HappyEyeballsRaceWire::decode(&race_raw[..39]), None);
}

#[test]
fn test_m172_03_register_unregister_privilege_enforcement_and_validation() {
    let sub = NetAgentEyeballsSubsystem::new();
    let uuid = sample_uuid(0x33);

    // Non-root `REGISTER` fails with `Eperm` and increments `unpriv_denials`.
    let mut reg_buf = NetAgentControlWire::new_register(NETAGENT_FLAG_VOLUNTARY, 2, uuid).encode();
    assert_eq!(
        sub.ioctl(17203, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut reg_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 1);
    assert_eq!(sub.active_agents_count(), 0);

    // Invalid parameters from root return `Einval` without incrementing `unpriv_denials`.
    for (flags, if_idx, bad_uuid) in [
        (NETAGENT_FLAG_VOLUNTARY, 0u32, uuid),
        (NETAGENT_FLAG_VOLUNTARY, 2, [0u8; 16]),
        (0x40, 2, uuid),
        (0xFFFF_0000, 2, uuid),
    ] {
        let mut bad = NetAgentControlWire::new_register(flags, if_idx, bad_uuid).encode();
        assert_eq!(
            sub.ioctl(17203, ROOT_EUID, NAGENT_IOC_CONTROL, &mut bad),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.unpriv_denials_count(), 1);

    // Valid root `REGISTER` allocates `agent_id >= 1` and sets `NETAGENT_FLAG_REGISTERED`.
    assert_eq!(
        sub.ioctl(17203, ROOT_EUID, NAGENT_IOC_CONTROL, &mut reg_buf),
        Ok(NETAGENT_CONTROL_WIRE_LEN)
    );
    let reg_out = NetAgentControlWire::decode(&reg_buf).unwrap();
    assert!(reg_out.agent_id >= 1);
    assert_eq!(
        reg_out.out_effective_flags,
        NETAGENT_FLAG_VOLUNTARY | NETAGENT_FLAG_REGISTERED
    );
    assert_eq!((reg_out.out_assert_count, reg_out.out_triggers), (0, 0));
    assert_eq!(sub.active_agents_count(), 1);

    // Non-root `UNREGISTER` fails with `Eperm` and increments `unpriv_denials`.
    let mut unreg_buf = NetAgentControlWire::new_unregister(reg_out.agent_id).encode();
    assert_eq!(
        sub.ioctl(17203, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut unreg_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 2);
    assert_eq!(sub.active_agents_count(), 1);

    // Root `UNREGISTER` removes `agent_id`, and repeat `UNREGISTER` returns `Enoent`.
    assert_eq!(
        sub.ioctl(17203, ROOT_EUID, NAGENT_IOC_CONTROL, &mut unreg_buf),
        Ok(NETAGENT_CONTROL_WIRE_LEN)
    );
    assert_eq!(sub.active_agents_count(), 0);
    assert_eq!(
        sub.ioctl(17203, ROOT_EUID, NAGENT_IOC_CONTROL, &mut unreg_buf),
        Err(Errno::Enoent)
    );
}

#[test]
fn test_m172_04_on_demand_assert_0_to_1_trigger_activation_and_unassert_deactivation() {
    let sub = NetAgentEyeballsSubsystem::new();
    let base_flags = NETAGENT_FLAG_VOLUNTARY | NETAGENT_FLAG_NEXUS_PROVIDER;
    let snap = sub
        .register_agent(100, ROOT_EUID, base_flags, 4, sample_uuid(0x44))
        .unwrap();

    // First non-root assertion (`0 -> 1`): activates agent and increments `triggers` to `1`.
    let mut a1 = NetAgentControlWire::new_assert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut a1),
        Ok(48)
    );
    let d1 = NetAgentControlWire::decode(&a1).unwrap();
    assert_eq!(
        d1.out_effective_flags,
        base_flags
            | NETAGENT_FLAG_REGISTERED
            | NETAGENT_FLAG_ACTIVE
            | NETAGENT_FLAG_KERNEL_ACTIVATED
    );
    assert_eq!((d1.out_assert_count, d1.out_triggers), (1, 1));
    assert_eq!(sub.active_assertions_count(), 1);

    // Second concurrent assertion (`1 -> 2`): increments `assert_count` without re-triggering.
    let mut a2 = NetAgentControlWire::new_assert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(1002, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut a2),
        Ok(48)
    );
    let d2 = NetAgentControlWire::decode(&a2).unwrap();
    assert_eq!((d2.out_assert_count, d2.out_triggers), (2, 1));
    assert_eq!(sub.active_assertions_count(), 2);

    // Unassert PID 1001 (`2 -> 1`): agent remains `ACTIVE | KERNEL_ACTIVATED`.
    let mut u1 = NetAgentControlWire::new_unassert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(1001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut u1),
        Ok(48)
    );
    let du1 = NetAgentControlWire::decode(&u1).unwrap();
    assert_ne!(du1.out_effective_flags & NETAGENT_FLAG_ACTIVE, 0);
    assert_eq!((du1.out_assert_count, du1.out_triggers), (1, 1));

    // Unassert PID 1002 (`1 -> 0`): clears `ACTIVE | KERNEL_ACTIVATED` while keeping base flags.
    let mut u2 = NetAgentControlWire::new_unassert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(1002, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut u2),
        Ok(48)
    );
    let du2 = NetAgentControlWire::decode(&u2).unwrap();
    assert_eq!(
        du2.out_effective_flags,
        base_flags | NETAGENT_FLAG_REGISTERED
    );
    assert_eq!((du2.out_assert_count, du2.out_triggers), (0, 1));
    assert_eq!(sub.active_assertions_count(), 0);

    // Subsequent `0 -> 1` assertion re-activates agent and bumps `triggers` to `2`.
    let mut a3 = NetAgentControlWire::new_assert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(1003, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut a3),
        Ok(48)
    );
    let d3 = NetAgentControlWire::decode(&a3).unwrap();
    assert_eq!((d3.out_assert_count, d3.out_triggers), (1, 2));
}

#[test]
fn test_m172_05_assert_unassert_error_paths_and_anti_spoof_pid_ownership() {
    let sub = NetAgentEyeballsSubsystem::new();
    let snap = sub
        .register_agent(100, ROOT_EUID, NETAGENT_FLAG_USER_ACTIVATED, 1, sample_uuid(0x55))
        .unwrap();

    // `ASSERT` with `caller_pid == 0` fails with `Einval`.
    let mut req = NetAgentControlWire::new_assert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(0, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut req),
        Err(Errno::Einval)
    );

    // `ASSERT` and `UNASSERT` on missing `agent_id` fail with `Enoent`.
    let mut missing_assert = NetAgentControlWire::new_assert(999).encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut missing_assert),
        Err(Errno::Enoent)
    );
    let mut missing_unassert = NetAgentControlWire::new_unassert(999).encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut missing_unassert),
        Err(Errno::Enoent)
    );

    // PID 2001 asserts `snap.agent_id`; unrelated PID 9999 cannot unassert PID 2001's assertion.
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut req),
        Ok(48)
    );
    let mut spoof_unassert = NetAgentControlWire::new_unassert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(9999, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut spoof_unassert),
        Err(Errno::Einval)
    );
    assert_eq!(sub.active_assertions_count(), 1);

    // PID 2001 unasserts once (`Ok`), then a second unassert fails with `Einval`.
    let mut valid_unassert = NetAgentControlWire::new_unassert(snap.agent_id).encode();
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut valid_unassert),
        Ok(48)
    );
    assert_eq!(
        sub.ioctl(2001, NON_ROOT_EUID, NAGENT_IOC_CONTROL, &mut valid_unassert),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m172_06_max_agents_32_table_capacity_and_slot_reuse() {
    let sub = NetAgentEyeballsSubsystem::new();
    let mut ids = Vec::new();

    for i in 1..=(NETAGENT_MAX_AGENTS as u8) {
        let snap = sub
            .register_agent(100, ROOT_EUID, NETAGENT_FLAG_VOLUNTARY, u32::from(i), sample_uuid(i))
            .unwrap();
        ids.push(snap.agent_id);
    }
    assert_eq!(sub.active_agents_count(), NETAGENT_MAX_AGENTS);
    assert_eq!(sub.snapshot_agents().len(), NETAGENT_MAX_AGENTS);

    // 33rd registration fails with `Enospc`.
    assert_eq!(
        sub.register_agent(100, ROOT_EUID, 0, 1, sample_uuid(0xFE)),
        Err(Errno::Enospc)
    );

    // Unregistering one slot frees capacity for a subsequent registration.
    sub.unregister_agent(ROOT_EUID, ids[0]).unwrap();
    assert_eq!(sub.active_agents_count(), NETAGENT_MAX_AGENTS - 1);
    let replacement = sub
        .register_agent(100, ROOT_EUID, NETAGENT_FLAG_NEXUS_PROVIDER, 9, sample_uuid(0xFD))
        .unwrap();
    assert!(replacement.agent_id > ids[0]);
    assert_eq!(sub.active_agents_count(), NETAGENT_MAX_AGENTS);
}
