//! Stage M172 (`v33.2.0`, Phase XXXV) — External Host Integration Tests (Part 2: RFC 8305
//! `Happy Eyeballs v2` IPv6 Head-Start Win, IPv4 Staggered Fallback, `CLAT46` NAT64 Fallback,
//! `on_process_exit` Selective Deactivation, and `/dev/netagent` User-VM `ioctl` + `sysctl [1, 253]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_agent_eyeballs::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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
fn test_m172_07_rfc8305_happy_eyeballs_v2_ipv6_head_start_win_within_250ms_budget() {
    let sub = NetAgentEyeballsSubsystem::new();

    // Dual-stack: IPv6 SRTT (`95ms`) is slower than IPv4 (`35ms`) by `60ms`, well within default
    // `250ms` (`delay_budget_us = 0 -> 250_000`) RFC 8305 head-start budget -> IPv6 wins!
    let mut r1 = HappyEyeballsRaceWire::new_race(3, 2, 95_000, 35_000, 1, 1, 0, 0).encode();
    assert_eq!(
        sub.ioctl(17207, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut r1),
        Ok(HAPPY_EYEBALLS_WIRE_LEN)
    );
    let out1 = HappyEyeballsRaceWire::decode(&r1).unwrap();
    assert_eq!(
        (
            out1.out_winner_family,
            out1.out_winner_if_index,
            out1.out_effective_latency_us,
            out1.out_v4_fallback_used,
        ),
        (HEV2_WINNER_AF_INET6, 3, 95_000, 0)
    );

    // Exact boundary tie `v6_srtt_us == v4_srtt_us + budget` (`285_000 == 35_000 + 250_000`) -> IPv6 wins!
    let mut r2 = HappyEyeballsRaceWire::new_race(5, 2, 285_000, 35_000, 1, 1, 1, 250_000).encode();
    assert_eq!(
        sub.ioctl(17207, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut r2),
        Ok(40)
    );
    let out2 = HappyEyeballsRaceWire::decode(&r2).unwrap();
    assert_eq!(
        (out2.out_winner_family, out2.out_winner_if_index, out2.out_v4_fallback_used),
        (HEV2_WINNER_AF_INET6, 5, 0)
    );

    // IPv6-only reachability (`v4_reachable = 0, clat46_available = 0`) -> IPv6 wins regardless of SRTT.
    let mut r3 = HappyEyeballsRaceWire::new_race(6, 0, 900_000, 10_000, 1, 0, 0, 50_000).encode();
    sub.ioctl(17207, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut r3)
        .unwrap();
    let out3 = HappyEyeballsRaceWire::decode(&r3).unwrap();
    assert_eq!(
        (out3.out_winner_family, out3.out_effective_latency_us, out3.out_v4_fallback_used),
        (HEV2_WINNER_AF_INET6, 900_000, 0)
    );
    assert_eq!((sub.v6_wins_count(), sub.v4_fallbacks_count()), (3, 0));
}

#[test]
fn test_m172_08_rfc8305_happy_eyeballs_v2_ipv4_staggered_fallback_and_v4_only() {
    let sub = NetAgentEyeballsSubsystem::new();

    // Severely degraded IPv6 (`420ms`) vs fast IPv4 (`30ms`) with default `250ms` stagger:
    // `30_000 + 250_000 = 280_000 < 420_000` -> IPv4 wins with staggered latency `280_000` us!
    let mut r1 = HappyEyeballsRaceWire::new_race(2, 7, 420_000, 30_000, 1, 1, 0, 0).encode();
    sub.ioctl(17208, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut r1)
        .unwrap();
    let out1 = HappyEyeballsRaceWire::decode(&r1).unwrap();
    assert_eq!(
        (
            out1.out_winner_family,
            out1.out_winner_if_index,
            out1.out_effective_latency_us,
            out1.out_v4_fallback_used,
        ),
        (HEV2_WINNER_AF_INET, 7, 280_000, 1)
    );

    // Pure IPv4-only (`v6_reachable = 0, v4_reachable = 1`): immediate IPv4 win without stagger penalty.
    let mut r2 = HappyEyeballsRaceWire::new_race(0, 8, 500_000, 22_000, 0, 1, 0, 0).encode();
    sub.ioctl(17208, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut r2)
        .unwrap();
    let out2 = HappyEyeballsRaceWire::decode(&r2).unwrap();
    assert_eq!(
        (
            out2.out_winner_family,
            out2.out_winner_if_index,
            out2.out_effective_latency_us,
            out2.out_v4_fallback_used,
        ),
        (HEV2_WINNER_AF_INET, 8, 22_000, 1)
    );
    assert_eq!((sub.v6_wins_count(), sub.v4_fallbacks_count()), (0, 2));
}

#[test]
fn test_m172_09_rfc8305_clat46_nat64_fallback_and_enetunreach_einval_guards() {
    let sub = NetAgentEyeballsSubsystem::new();

    // IPv6-only cellular interface reaching IPv4 literal via `CLAT46` (`v6_if_index = 4`).
    let mut clat1 = HappyEyeballsRaceWire::new_race(4, 0, 0, 48_000, 0, 0, 1, 0).encode();
    sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut clat1)
        .unwrap();
    let d1 = HappyEyeballsRaceWire::decode(&clat1).unwrap();
    assert_eq!(
        (
            d1.out_winner_family,
            d1.out_winner_if_index,
            d1.out_effective_latency_us,
            d1.out_v4_fallback_used,
        ),
        (HEV2_WINNER_CLAT46, 4, 48_000, 1)
    );

    // `CLAT46` with `v6_if_index = 0` falls back to `v4_if_index = 9`.
    let mut clat2 = HappyEyeballsRaceWire::new_race(0, 9, 0, 52_000, 0, 0, 1, 50_000).encode();
    sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut clat2)
        .unwrap();
    let d2 = HappyEyeballsRaceWire::decode(&clat2).unwrap();
    assert_eq!((d2.out_winner_family, d2.out_winner_if_index), (HEV2_WINNER_CLAT46, 9));
    assert_eq!(sub.v4_fallbacks_count(), 2);

    // All paths unreachable -> `Enetunreach`.
    let mut unreach = HappyEyeballsRaceWire::new_race(1, 2, 10_000, 10_000, 0, 0, 0, 0).encode();
    assert_eq!(
        sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut unreach),
        Err(Errno::Enetunreach)
    );

    // Both `if_index == 0` or `delay_budget_us > 2_000_000` -> `Einval`; `2_000_000` is valid.
    let mut no_iface = HappyEyeballsRaceWire::new_race(0, 0, 10_000, 10_000, 1, 1, 0, 0).encode();
    assert_eq!(
        sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut no_iface),
        Err(Errno::Einval)
    );
    let mut bad_budget =
        HappyEyeballsRaceWire::new_race(1, 2, 10_000, 10_000, 1, 1, 0, 2_000_001).encode();
    assert_eq!(
        sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut bad_budget),
        Err(Errno::Einval)
    );
    let mut max_budget =
        HappyEyeballsRaceWire::new_race(1, 2, 10_000, 10_000, 1, 1, 0, 2_000_000).encode();
    assert_eq!(
        sub.ioctl(17209, NON_ROOT_EUID, NAGENT_IOC_EYEBALLS_RACE, &mut max_budget),
        Ok(40)
    );
}

#[test]
fn test_m172_10_on_process_exit_multi_assertion_cleanup_and_selective_deactivation() {
    let sub = NetAgentEyeballsSubsystem::new();
    let ag_a = sub
        .register_agent(1, ROOT_EUID, NETAGENT_FLAG_VOLUNTARY, 1, sample_uuid(0xA1))
        .unwrap();
    let ag_b = sub
        .register_agent(1, ROOT_EUID, NETAGENT_FLAG_NEXUS_PROVIDER, 2, sample_uuid(0xB2))
        .unwrap();

    // PID 500 asserts Agent A twice and Agent B once; PID 501 also asserts Agent B once.
    sub.assert_agent(500, ag_a.agent_id).unwrap();
    sub.assert_agent(500, ag_a.agent_id).unwrap();
    sub.assert_agent(500, ag_b.agent_id).unwrap();
    sub.assert_agent(501, ag_b.agent_id).unwrap();
    assert_eq!(sub.active_assertions_count(), 4);

    // `on_process_exit(0)` is a no-op.
    sub.on_process_exit(0);
    assert_eq!(sub.active_assertions_count(), 4);

    // `on_process_exit(500)` releases 3 assertions: deactivates Agent A (`2 -> 0`), keeps Agent B active (`2 -> 1`).
    sub.on_process_exit(500);
    assert_eq!(sub.active_agents_count(), 2);
    assert_eq!(sub.active_assertions_count(), 1);

    let snap_a = sub.get_agent(ag_a.agent_id).unwrap();
    assert_eq!(snap_a.assert_count, 0);
    assert_eq!(
        snap_a.effective_flags & (NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED),
        0
    );

    let snap_b = sub.get_agent(ag_b.agent_id).unwrap();
    assert_eq!(snap_b.assert_count, 1);
    assert_eq!(
        snap_b.effective_flags & (NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED),
        NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED
    );

    // `on_process_exit(501)` releases the final assertion on Agent B (`1 -> 0`) and deactivates it.
    sub.on_process_exit(501);
    assert_eq!(sub.active_assertions_count(), 0);
    let snap_b_after = sub.get_agent(ag_b.agent_id).unwrap();
    assert_eq!(
        snap_b_after.effective_flags & (NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED),
        0
    );
}

#[test]
fn test_m172_11_ioctl_dev_netagent_user_vm_read_at_poll_and_sysctl_253_summary() {
    let sub = NetAgentEyeballsSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(17211, ROOT_EUID, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(17212, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_CONTROL, 0, &root_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_netagent(0xCAFE_BABE, root_va, &root_proc),
        Err(Errno::Enotty)
    );

    // 1) Root registers an agent; non-root registration attempt records 1 `unpriv_denials`.
    let reg = NetAgentControlWire::new_register(NETAGENT_FLAG_VOLUNTARY, 2, sample_uuid(0x77));
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &reg.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_CONTROL, user_va, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va, &reg.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_CONTROL, root_va, &root_proc),
        Ok(0)
    );
    let reg_done = NetAgentControlWire::decode(
        &root_proc.task.vm.lock().read_user_bytes(root_va, 48).unwrap(),
    )
    .unwrap();

    // 2) User process asserts the registered agent via `ioctl_dev_netagent`.
    let assert_req = NetAgentControlWire::new_assert(reg_done.agent_id);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &assert_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_CONTROL, user_va, &user_proc),
        Ok(0)
    );

    // 3) Run 1 IPv6 win + 1 CLAT46 fallback race through user VM.
    let v6_race = HappyEyeballsRaceWire::new_race(2, 1, 40_000, 35_000, 1, 1, 0, 0);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x80, &v6_race.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_EYEBALLS_RACE, user_va + 0x80, &user_proc),
        Ok(0)
    );

    let clat_race = HappyEyeballsRaceWire::new_race(2, 0, 0, 55_000, 0, 0, 1, 0);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x100, &clat_race.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_netagent(NAGENT_IOC_EYEBALLS_RACE, user_va + 0x100, &user_proc),
        Ok(0)
    );

    let expected_summary =
        "active_agents=1 active_assertions=1 v6_wins=1 v4_fallbacks=1 unpriv_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_agent_eyeballs {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], expected_status.as_bytes());
    assert_eq!(sub.read_at(n, &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_agents=0 active_assertions=0 v6_wins=0 v4_fallbacks=0 unpriv_denials=0"
    );
}
