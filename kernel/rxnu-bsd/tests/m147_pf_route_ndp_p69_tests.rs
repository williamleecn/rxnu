//! Stage M147 (`v28.2.0`, Phase XXX) — External Host Integration Tests (Part 2: IPv6 `NDP` /
//! `DAD` Conflict Detection, `/dev/pfroute` `ioctl` Handlers, Process Exit Preservation, and
//! Telemetry Summary Formatting).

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
