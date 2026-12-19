//! Stage M147 (`v28.2.0`, Phase XXX) — External Host Integration Tests (Part 1: Constants,
//! Wire Codecs, `RTF_IFSCOPE` Add/Delete Validation, and LPM Lookup Scoping).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pf_route_ndp::*;

const NON_ROOT_EUID: u32 = 501;
const FE80_NEIGHBOR_10: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const MAC_LOCAL_A: [u8; 6] = [0x52, 0x54, 0x00, 0x14, 0x70, 0x0A];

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
