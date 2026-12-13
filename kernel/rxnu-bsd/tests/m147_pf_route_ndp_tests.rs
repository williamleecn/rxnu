//! Stage M147 (`v28.2.0`, Phase XXX) — External Host Integration Tests for Darwin `PF_ROUTE`
//! (`AF_ROUTE = 17`, `RTM_VERSION = 5`), `RTF_IFSCOPE` (`0x0100_0000`) Interface-Scoped
//! Longest-Prefix-Match (LPM) Forwarding Information Base (FIB), IPv6 `NDP` (RFC 4861 `NUD`
//! Reachability & `DAD` Duplicate Address Detection), `/dev/pfroute` `ioctl` Wire Codecs, and
//! `sysctl [1, 228]` (`kern.pf_route_ndp_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pf_route_ndp::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;
const FE80_NEIGHBOR_10: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const MAC_LOCAL_A: [u8; 6] = [0x52, 0x54, 0x00, 0x14, 0x70, 0x0A];
const MAC_FOREIGN_B: [u8; 6] = [0x52, 0x54, 0x00, 0x14, 0x70, 0x0B];

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m147_01_pf_route_ndp_constants_and_ioctl_codes() {
    assert_eq!(DEV_PFROUTE_PATH, "/dev/pfroute");
    assert_eq!(KERN_PF_ROUTE_NDP_SUMMARY_OID, 228);
    assert_eq!((AF_ROUTE_DARWIN, PF_ROUTE_DARWIN), (17, 17));
    assert_eq!(RTM_VERSION_DARWIN, 5);
    assert_eq!((RTM_ADD, RTM_DELETE, RTM_GET), (0x1, 0x2, 0x4));
    assert_eq!((RTF_UP, RTF_GATEWAY, RTF_IFSCOPE), (0x1, 0x2, 0x0100_0000));
    assert_eq!(
        (NDP_NUD_INCOMPLETE, NDP_NUD_REACHABLE, NDP_NUD_STALE, NDP_NUD_PROBE),
        (1, 2, 3, 4)
    );
    assert_eq!(
        (NDP_WIRE_OP_UPSERT_NA, NDP_WIRE_OP_DAD_CHECK, NDP_WIRE_OP_DELETE),
        (1, 2, 3)
    );
    assert_eq!((PFROUTE_CMD_WIRE_LEN, PFROUTE_NDP_WIRE_LEN), (24, 32));
    assert_eq!(PFROUTE_IOC_RTM_CMD, 0xC018_5201);
    assert_eq!(PFROUTE_IOC_NDP_NEIGHBOR, 0xC020_5202);
}

#[test]
fn test_m147_02_pf_route_cmd_24b_and_ndp_32b_wire_codecs() {
    assert_eq!((PfRouteCmdWire::SIZE, core::mem::size_of::<PfRouteCmdWire>()), (24, 24));
    assert_eq!((PfRouteNdpWire::SIZE, core::mem::size_of::<PfRouteNdpWire>()), (32, 32));

    let cmd = PfRouteCmdWire::new(
        RTM_ADD,
        24,
        0x1234,
        RTF_UP | RTF_GATEWAY | RTF_IFSCOPE,
        [10, 20, 30, 0],
        [10, 20, 30, 1],
        3,
        7,
    );
    let cmd_raw = cmd.encode();
    assert_eq!(cmd_raw.len(), 24);
    assert_eq!((cmd_raw[0], cmd_raw[1]), (RTM_ADD, 24));
    assert_eq!(&cmd_raw[8..16], &[10, 20, 30, 0, 10, 20, 30, 1]);
    assert_eq!(&cmd_raw[16..20], &3u32.to_le_bytes());
    assert_eq!(&cmd_raw[20..24], &7u32.to_le_bytes());
    assert_eq!(PfRouteCmdWire::decode(&cmd_raw), Some(cmd));
    assert_eq!(
        PfRouteCmdWire::decode(&PfRouteCmdWire::default().encode()),
        Some(PfRouteCmdWire::default())
    );
    assert_eq!(PfRouteCmdWire::decode(&cmd_raw[..23]), None);
    assert_eq!(PfRouteCmdWire::decode(&[]), None);

    let ndp = PfRouteNdpWire::new(
        NDP_WIRE_OP_DAD_CHECK,
        NDP_NUD_REACHABLE,
        MAC_LOCAL_A,
        FE80_NEIGHBOR_10,
        2,
        1,
    );
    let ndp_raw = ndp.encode();
    assert_eq!(ndp_raw.len(), 32);
    assert_eq!((ndp_raw[0], ndp_raw[1]), (NDP_WIRE_OP_DAD_CHECK, NDP_NUD_REACHABLE));
    assert_eq!(&ndp_raw[2..8], &MAC_LOCAL_A);
    assert_eq!(&ndp_raw[8..24], &FE80_NEIGHBOR_10);
    assert_eq!(&ndp_raw[24..28], &2u32.to_le_bytes());
    assert_eq!(&ndp_raw[28..32], &1u32.to_le_bytes());
    assert_eq!(PfRouteNdpWire::decode(&ndp_raw), Some(ndp));
    assert_eq!(
        PfRouteNdpWire::decode(&PfRouteNdpWire::default().encode()),
        Some(PfRouteNdpWire::default())
    );
    assert_eq!(PfRouteNdpWire::decode(&ndp_raw[..31]), None);
    assert_eq!(PfRouteNdpWire::decode(&[]), None);
}

#[test]
fn test_m147_03_route_add_and_delete_scoped_v4_eperm_root_gate_and_validation() {
    let sub = PfRouteNdpSubsystem::new();

    assert_eq!(
        sub.route_add_scoped_v4_raw(NON_ROOT_EUID, [10, 0, 0, 0], 8, [10, 0, 0, 1], 1, RTF_GATEWAY),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 33, [10, 0, 0, 1], 1, RTF_GATEWAY),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 8, [10, 0, 0, 1], 0, RTF_GATEWAY),
        Err(Errno::Einval)
    );
    assert_eq!((sub.fib_routes_count(), sub.rtm_messages_count()), (0, 0));

    // Host bits in `[10, 99, 88, 77]/8` normalize to `[10, 0, 0, 0]/8`; duplicate unscoped add -> `Eexist`.
    assert_eq!(
        sub.route_add_scoped_v4_raw(0, [10, 99, 88, 77], 8, [10, 0, 0, 1], 1, RTF_GATEWAY),
        Ok(())
    );
    assert_eq!(
        sub.route_add_scoped_v4_raw(0, [10, 1, 2, 3], 8, [10, 0, 0, 1], 1, RTF_GATEWAY),
        Err(Errno::Eexist)
    );

    // Per-interface `RTF_IFSCOPE` routes for `/8` coexist across distinct scopes (`if 1`, `if 2`).
    let scoped = RTF_GATEWAY | RTF_IFSCOPE;
    assert_eq!(sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 8, [10, 1, 0, 1], 1, scoped), Ok(()));
    assert_eq!(sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 8, [10, 2, 0, 1], 2, scoped), Ok(()));
    assert_eq!((sub.fib_routes_count(), sub.rtm_messages_count()), (3, 3));

    assert_eq!(
        sub.route_delete_scoped_v4_raw(NON_ROOT_EUID, [10, 0, 0, 0], 8, 2),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 33, 1), Err(Errno::Enoent));

    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 8, 2), Ok(()));
    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 8, 2), Err(Errno::Enoent));
    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 8, 1), Ok(()));
    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 8, 0), Ok(()));
    assert_eq!(sub.route_delete_scoped_v4_raw(0, [10, 0, 0, 0], 8, 0), Err(Errno::Enoent));
    assert_eq!((sub.fib_routes_count(), sub.rtm_messages_count()), (0, 6));
}

#[test]
fn test_m147_04_route_lookup_lpm_v4_longest_prefix_match_and_rtf_ifscope_scoping() {
    let sub = PfRouteNdpSubsystem::new();
    assert_eq!(sub.route_lookup_lpm_v4_raw([10, 0, 20, 5], None), None);

    let scoped = RTF_GATEWAY | RTF_IFSCOPE;
    sub.route_add_scoped_v4_raw(0, [0, 0, 0, 0], 0, [192, 168, 1, 1], 1, RTF_GATEWAY).unwrap();
    sub.route_add_scoped_v4_raw(0, [0, 0, 0, 0], 0, [10, 77, 0, 1], 4, scoped).unwrap();
    sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 8, [10, 0, 0, 1], 1, RTF_GATEWAY).unwrap();
    sub.route_add_scoped_v4_raw(0, [10, 0, 20, 0], 24, [10, 0, 20, 1], 2, RTF_GATEWAY).unwrap();
    sub.route_add_scoped_v4_raw(0, [10, 0, 20, 0], 24, [10, 0, 20, 254], 3, scoped).unwrap();

    // Unscoped lookup prefers `/24` (`if 2`) over `/8` (`if 1`) and skips `if 3`'s `RTF_IFSCOPE` `/24`.
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([10, 0, 20, 55], None),
        Some((2, [10, 0, 20, 1], 24))
    );
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([10, 0, 99, 55], None),
        Some((1, [10, 0, 0, 1], 8))
    );

    // Scoped lookup `Some(3)` tie-breaks `/24` in favor of `RTF_IFSCOPE`; `Some(4)` prefers `/24` over `/0`.
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([10, 0, 20, 55], Some(3)),
        Some((3, [10, 0, 20, 254], 24))
    );
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([10, 0, 20, 55], Some(4)),
        Some((2, [10, 0, 20, 1], 24))
    );

    // Default route selection: unscoped `None` -> `if 1`, scoped `Some(4)` -> `if 4`.
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([8, 8, 8, 8], None),
        Some((1, [192, 168, 1, 1], 0))
    );
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([8, 8, 8, 8], Some(4)),
        Some((4, [10, 77, 0, 1], 0))
    );
    assert_eq!(sub.lpm_lookups_count(), 7);
}

#[test]
fn test_m147_05_ndp_upsert_delete_and_dad_conflict_same_mac_vs_foreign_mac() {
    let sub = PfRouteNdpSubsystem::new();

    assert_eq!(
        sub.ndp_upsert_neighbor_raw(NON_ROOT_EUID, FE80_NEIGHBOR_10, MAC_LOCAL_A, 2, NDP_NUD_REACHABLE),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ndp_upsert_neighbor_raw(0, [0u8; 16], MAC_LOCAL_A, 2, NDP_NUD_REACHABLE),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_LOCAL_A, 0, NDP_NUD_REACHABLE),
        Err(Errno::Einval)
    );
    for bad_nud in [0u8, 5u8, 99u8] {
        assert_eq!(
            sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_LOCAL_A, 2, bad_nud),
            Err(Errno::Einval)
        );
    }

    assert_eq!(
        sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_LOCAL_A, 2, NDP_NUD_REACHABLE),
        Ok(())
    );
    assert_eq!(sub.ndp_neighbors_count(), 1);

    // Different interface (`if 3`) or same local MAC (`MAC_LOCAL_A`) must NOT report a DAD conflict.
    assert!(!sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_FOREIGN_B, 3));
    assert!(!sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_LOCAL_A, 2));
    assert_eq!(sub.dad_conflicts_count(), 0);

    // Foreign link-layer MAC (`MAC_FOREIGN_B`) owning `(if 2, fe80::10)` triggers DAD conflict!
    assert!(sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_FOREIGN_B, 2));
    assert_eq!(sub.dad_conflicts_count(), 1);

    // Updating existing entry in place updates cached MAC without duplicating neighbor count.
    assert_eq!(
        sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_FOREIGN_B, 2, NDP_NUD_STALE),
        Ok(())
    );
    assert_eq!(sub.ndp_neighbors_count(), 1);
    assert!(!sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_FOREIGN_B, 2));
    assert!(sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_LOCAL_A, 2));
    assert_eq!(sub.dad_conflicts_count(), 2);

    assert_eq!(sub.ndp_delete_neighbor_raw(NON_ROOT_EUID, FE80_NEIGHBOR_10, 2), Err(Errno::Eperm));
    assert_eq!(sub.ndp_delete_neighbor_raw(0, [0u8; 16], 2), Err(Errno::Einval));
    assert_eq!(sub.ndp_delete_neighbor_raw(0, FE80_NEIGHBOR_10, 0), Err(Errno::Einval));
    assert_eq!(sub.ndp_delete_neighbor_raw(0, FE80_NEIGHBOR_10, 3), Err(Errno::Enoent));
    assert_eq!(sub.ndp_delete_neighbor_raw(0, FE80_NEIGHBOR_10, 2), Ok(()));
    assert_eq!(sub.ndp_delete_neighbor_raw(0, FE80_NEIGHBOR_10, 2), Err(Errno::Enoent));
    assert_eq!(sub.ndp_neighbors_count(), 0);
}

#[test]
fn test_m147_06_ioctl_dev_pfroute_rtm_cmd_add_get_delete_and_eperm() {
    let sub = PfRouteNdpSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14760, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14761, 0, Arc::clone(&vfs), false);
    let user_va = map_user_rw(&user_proc, 0x5200_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x5200_0000, 4096);

    for cmd in [PFROUTE_IOC_RTM_CMD, PFROUTE_IOC_NDP_NEIGHBOR] {
        assert_eq!(sub.ioctl_dev_pfroute(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_pfroute(0xDEAD_BEEF, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, 0xDEAD_0000, &root_proc), Err(Errno::Efault));

    let add_v4 = PfRouteCmdWire::new(RTM_ADD, 8, 0, RTF_GATEWAY, [10, 0, 0, 0], [10, 0, 0, 1], 1, 0);
    write_user_slice(&user_proc, user_va, &add_v4.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, user_va, &user_proc), Err(Errno::Eperm));

    write_user_slice(
        &root_proc,
        root_va,
        &PfRouteCmdWire::new(99, 8, 0, 0, [10, 0, 0, 0], [0; 4], 1, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, root_va, &root_proc), Err(Errno::Einval));

    // Root installs unscoped `/8` (`if 1`) and `RTF_IFSCOPE` `/24` (`if 3`).
    write_user_slice(&root_proc, root_va, &add_v4.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, root_va, &root_proc), Ok(0));

    let add_scoped = PfRouteCmdWire::new(
        RTM_ADD, 24, 0, RTF_GATEWAY | RTF_IFSCOPE, [10, 0, 20, 0], [10, 0, 20, 1], 3, 0,
    );
    write_user_slice(&root_proc, root_va, &add_scoped.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, root_va, &root_proc), Ok(0));

    // Unprivileged `RTM_GET`: unscoped (`ifscope_idx = 0`) resolves `if 1`, scoped `3` resolves `if 3`.
    for (req_scope, expected_if) in [(0u32, 1u32), (3u32, 3u32)] {
        let get_req = PfRouteCmdWire::new(RTM_GET, 32, 0, 0, [10, 0, 20, 9], [0; 4], req_scope, 0);
        write_user_slice(&user_proc, user_va, &get_req.encode());
        assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, user_va, &user_proc), Ok(0));
        let out = PfRouteCmdWire::decode(&read_user_vec(&user_proc, user_va, 24)).unwrap();
        assert_eq!(out.out_matched_if, expected_if);
    }

    for (dst, plen, scope) in [([10, 0, 20, 0], 24u8, 3u32), ([10, 0, 0, 0], 8u8, 1u32)] {
        let del_req = PfRouteCmdWire::new(RTM_DELETE, plen, 0, 0, dst, [0; 4], scope, 0);
        write_user_slice(&root_proc, root_va, &del_req.encode());
        assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, root_va, &root_proc), Ok(0));
    }
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_RTM_CMD, user_va, &user_proc), Err(Errno::Enoent));
}

#[test]
fn test_m147_07_ioctl_dev_pfroute_ndp_neighbor_upsert_dad_check_and_delete() {
    let sub = PfRouteNdpSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14770, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14771, 0, Arc::clone(&vfs), false);
    let user_va = map_user_rw(&user_proc, 0x5210_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x5210_0000, 4096);

    let bad = PfRouteNdpWire::new(99, NDP_NUD_REACHABLE, MAC_LOCAL_A, FE80_NEIGHBOR_10, 2, 0);
    write_user_slice(&root_proc, root_va, &bad.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, root_va, &root_proc), Err(Errno::Einval));

    let upsert = PfRouteNdpWire::new(
        NDP_WIRE_OP_UPSERT_NA, NDP_NUD_REACHABLE, MAC_LOCAL_A, FE80_NEIGHBOR_10, 2, 0,
    );
    write_user_slice(&user_proc, user_va, &upsert.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, user_va, &user_proc), Err(Errno::Eperm));

    write_user_slice(&root_proc, root_va, &upsert.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, root_va, &root_proc), Ok(0));

    // Same-MAC DAD check -> `out_dad_conflict == 0`; foreign-MAC DAD check -> `out_dad_conflict == 1`.
    for (probe_mac, expected_conflict) in [(MAC_LOCAL_A, 0u32), (MAC_FOREIGN_B, 1u32)] {
        let dad = PfRouteNdpWire::new(
            NDP_WIRE_OP_DAD_CHECK, NDP_NUD_REACHABLE, probe_mac, FE80_NEIGHBOR_10, 2, 0,
        );
        write_user_slice(&user_proc, user_va, &dad.encode());
        assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, user_va, &user_proc), Ok(0));
        let out = PfRouteNdpWire::decode(&read_user_vec(&user_proc, user_va, 32)).unwrap();
        assert_eq!(out.out_dad_conflict, expected_conflict);
    }
    assert_eq!(sub.dad_conflicts_count(), 1);

    let del = PfRouteNdpWire::new(NDP_WIRE_OP_DELETE, 0, [0; 6], FE80_NEIGHBOR_10, 2, 0);
    write_user_slice(&user_proc, user_va, &del.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, user_va, &user_proc), Err(Errno::Eperm));
    write_user_slice(&root_proc, root_va, &del.encode());
    assert_eq!(sub.ioctl_dev_pfroute(PFROUTE_IOC_NDP_NEIGHBOR, root_va, &root_proc), Ok(0));
    assert_eq!(sub.ndp_neighbors_count(), 0);
}

#[test]
fn test_m147_08_on_process_exit_preserves_system_global_fib_and_ndp_cache() {
    let sub = PfRouteNdpSubsystem::new();
    sub.route_add_scoped_v4_raw(0, [172, 16, 40, 0], 24, [172, 16, 40, 1], 2, RTF_GATEWAY | RTF_IFSCOPE)
        .unwrap();
    sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_LOCAL_A, 2, NDP_NUD_REACHABLE)
        .unwrap();

    sub.on_process_exit(14780);

    assert_eq!((sub.fib_routes_count(), sub.ndp_neighbors_count()), (1, 1));
    assert_eq!(
        sub.route_lookup_lpm_v4_raw([172, 16, 40, 99], Some(2)),
        Some((2, [172, 16, 40, 1], 24))
    );
    assert!(sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_FOREIGN_B, 2));
}

#[test]
fn test_m147_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = PfRouteNdpSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "fib_routes=0 ndp_entries=0 rtm_msgs=0 lpm_lookups=0 dad_conflicts=0"
    );

    sub.route_add_scoped_v4_raw(0, [10, 0, 0, 0], 8, [10, 0, 0, 1], 1, RTF_GATEWAY).unwrap();
    sub.route_add_scoped_v4_raw(0, [10, 0, 20, 0], 24, [10, 0, 20, 1], 2, RTF_GATEWAY | RTF_IFSCOPE)
        .unwrap();
    sub.route_delete_scoped_v4_raw(0, [10, 0, 20, 0], 24, 2).unwrap();

    assert_eq!(sub.route_lookup_lpm_v4_raw([10, 0, 20, 5], None), Some((1, [10, 0, 0, 1], 8)));
    assert_eq!(sub.route_lookup_lpm_v4_raw([192, 168, 1, 1], None), None);

    sub.ndp_upsert_neighbor_raw(0, FE80_NEIGHBOR_10, MAC_LOCAL_A, 1, NDP_NUD_REACHABLE)
        .unwrap();
    assert!(!sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_LOCAL_A, 1));
    assert!(sub.ndp_check_dad_conflict_raw(FE80_NEIGHBOR_10, MAC_FOREIGN_B, 1));

    let expected = "fib_routes=1 ndp_entries=1 rtm_msgs=3 lpm_lookups=2 dad_conflicts=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
