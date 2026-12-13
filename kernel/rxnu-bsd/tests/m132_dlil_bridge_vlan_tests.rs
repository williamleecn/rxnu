//! Stage M132 (`v25.2.0`, Phase XXVII) — External Host Integration Tests for Darwin `DLIL`
//! Data Link Interface Layer (`/dev/dlil`, `DlilBridgeVlanSubsystem`), `if_bridge`
//! (`bridge0..bridge3` MAC-Learning L2 Virtual Switch, Flood / Unicast / Hairpin Filtering),
//! IEEE `802.1Q` `if_vlan` (`vlan0..vlan3` `0x8100` PCP + VID `1..=4094` Push/Pop Engine),
//! `PF_NDRV` (`AF_NDRV = 27`) `feth0..feth3` Paired Virtual Ethernet Plane, `DlilBridgeCfgWire`
//! (16B) / `DlilVlanCfgWire` (16B) / `DlilBridgeFwdWire` (24B) Codecs, and `sysctl [1, 213]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::dlil_bridge_vlan::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

fn build_eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn test_m132_01_dlil_bridge_vlan_constants_and_ioctl_codes() {
    assert_eq!(DEV_DLIL_PATH, "/dev/dlil");
    assert_eq!(KERN_DLIL_BRIDGE_VLAN_SUMMARY_OID, 213);
    assert_eq!(AF_NDRV_DARWIN, 27);
    assert_eq!(PF_NDRV_DARWIN, 27);

    assert_eq!(ETHERTYPE_IPV4, 0x0800);
    assert_eq!(ETHERTYPE_VLAN_8021Q, 0x8100);
    assert_eq!(ETHERTYPE_VLAN, 0x8100);
    assert_eq!((VLAN_ID_MIN, VLAN_ID_MAX, VLAN_PCP_MAX), (1, 4094, 7));
    assert_eq!((ETH_HEADER_LEN, VLAN_8021Q_TAG_LEN, VLAN_TAGGED_ETH_MIN_LEN), (14, 4, 18));

    assert_eq!((MAX_BRIDGE_UNITS, MAX_BRIDGES), (4, 4));
    assert_eq!((MAX_BRIDGE_MEMBER_PORTS, MAX_BRIDGE_FDB_ENTRIES), (32, 128));
    assert_eq!((MAX_VLAN_UNITS, MAX_VLANS), (4, 4));
    assert_eq!((MAX_FETH_UNITS, MAX_FETH_PAIRS), (4, 4));
    assert_eq!(DEFAULT_BRIDGE_FWD_TEST_FRAME_LEN, 64);

    assert_eq!(DLIL_IOC_BRIDGE_CFG, 0xC010_4401);
    assert_eq!(DLIL_IOC_VLAN_CFG, 0xC010_4402);
    assert_eq!(DLIL_IOC_BRIDGE_FWD_TEST, 0xC018_4403);
    assert_eq!(
        (DLIL_BRIDGE_CFG_WIRE_LEN, DLIL_VLAN_CFG_WIRE_LEN, DLIL_BRIDGE_FWD_WIRE_LEN),
        (16, 16, 24)
    );
    assert_eq!(
        (DLIL_BRIDGE_OP_CREATE, DLIL_BRIDGE_OP_ADD_MEMBER_PORT, DLIL_BRIDGE_OP_DESTROY),
        (1, 2, 3)
    );
    assert_eq!((DLIL_VLAN_OP_ATTACH, DLIL_VLAN_OP_DETACH), (1, 2));
}

#[test]
fn test_m132_02_bridge_cfg_16b_vlan_cfg_16b_and_bridge_fwd_24b_wire_codecs() {
    assert_eq!(
        (DlilBridgeCfgWire::SIZE, core::mem::size_of::<DlilBridgeCfgWire>()),
        (16, 16)
    );
    assert_eq!(
        (DlilVlanCfgWire::SIZE, core::mem::size_of::<DlilVlanCfgWire>()),
        (16, 16)
    );
    assert_eq!(
        (DlilBridgeFwdWire::SIZE, core::mem::size_of::<DlilBridgeFwdWire>()),
        (24, 24)
    );

    let bcfg = DlilBridgeCfgWire::new(2, DLIL_BRIDGE_OP_ADD_MEMBER_PORT, 7, 3);
    let bcfg_raw = bcfg.encode();
    assert_eq!(bcfg_raw.len(), 16);
    assert_eq!(DlilBridgeCfgWire::decode(&bcfg_raw), Some(bcfg));
    assert_eq!(
        DlilBridgeCfgWire::decode(&DlilBridgeCfgWire::default().encode()),
        Some(DlilBridgeCfgWire::default())
    );
    assert_eq!(DlilBridgeCfgWire::decode(&bcfg_raw[..15]), None);
    assert_eq!(DlilBridgeCfgWire::decode(&[]), None);

    let vcfg = DlilVlanCfgWire::new(1, DLIL_VLAN_OP_ATTACH, 4094, 6, 3);
    let vcfg_raw = vcfg.encode();
    assert_eq!(vcfg_raw.len(), 16);
    assert_eq!(DlilVlanCfgWire::decode(&vcfg_raw), Some(vcfg));
    assert_eq!(
        DlilVlanCfgWire::decode(&DlilVlanCfgWire::default().encode()),
        Some(DlilVlanCfgWire::default())
    );
    assert_eq!(DlilVlanCfgWire::decode(&vcfg_raw[..15]), None);
    assert_eq!(DlilVlanCfgWire::decode(&[]), None);

    let dst = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let fwd = DlilBridgeFwdWire::new(0, 1, dst, src, 0b0100);
    let fwd_raw = fwd.encode();
    assert_eq!(fwd_raw.len(), 24);
    assert_eq!(DlilBridgeFwdWire::decode(&fwd_raw), Some(fwd));
    assert_eq!(
        DlilBridgeFwdWire::decode(&DlilBridgeFwdWire::default().encode()),
        Some(DlilBridgeFwdWire::default())
    );
    assert_eq!(DlilBridgeFwdWire::decode(&fwd_raw[..23]), None);
    assert_eq!(DlilBridgeFwdWire::decode(&[]), None);
}

#[test]
fn test_m132_03_create_destroy_bridge_root_gate_and_add_member_ports() {
    let sub = DlilBridgeVlanSubsystem::new();

    assert_eq!(sub.create_bridge_raw(NON_ROOT_EUID, 0), Err(Errno::Eperm));
    assert_eq!(sub.create_bridge_raw(0, MAX_BRIDGE_UNITS), Err(Errno::Einval));
    assert_eq!(sub.bridge_add_member_raw(0, 0), Err(Errno::Enoent));
    assert_eq!(sub.destroy_bridge_raw(0, 0), Err(Errno::Enoent));

    assert_eq!(sub.create_bridge_raw(0, 0), Ok(()));
    assert_eq!(sub.create_bridge_raw(0, 0), Err(Errno::Eexist));
    assert_eq!(sub.active_bridges_count(), 1);

    assert_eq!(sub.bridge_add_member_raw(0, 0), Ok(1));
    assert_eq!(sub.bridge_add_member_raw(0, 0), Ok(1));
    assert_eq!(sub.bridge_add_member_raw(0, 2), Ok(2));
    assert_eq!(sub.bridge_add_member_raw(0, 31), Ok(3));
    assert_eq!(sub.bridge_add_member_raw(0, MAX_BRIDGE_MEMBER_PORTS), Err(Errno::Einval));
    assert_eq!(sub.bridge_add_member_raw(MAX_BRIDGE_UNITS, 0), Err(Errno::Einval));

    assert_eq!(sub.destroy_bridge_raw(NON_ROOT_EUID, 0), Err(Errno::Eperm));
    assert_eq!(sub.destroy_bridge_raw(0, MAX_BRIDGE_UNITS), Err(Errno::Einval));
    assert_eq!(sub.destroy_bridge_raw(0, 0), Ok(()));
    assert_eq!(sub.active_bridges_count(), 0);
}

#[test]
fn test_m132_04_bridge_forward_frame_flood_mac_learning_unicast_and_hairpin() {
    let sub = DlilBridgeVlanSubsystem::new();
    sub.create_bridge_raw(0, 0).unwrap();
    for port in [0u32, 1, 2] {
        sub.bridge_add_member_raw(0, port).unwrap();
    }

    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0A];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0B];
    let bcast = [0xFF; 6];

    // Inactive bridge unit or non-member ingress port fails cleanly.
    assert_eq!(sub.bridge_forward_frame_raw(1, 0, mac_a, bcast, 64), Err(Errno::Enoent));
    assert_eq!(sub.bridge_forward_frame_raw(0, 3, mac_a, bcast, 64), Err(Errno::Einval));

    // 1. Broadcast from `mac_a` on port `0` learns `mac_a -> 0` and floods to `{1, 2}` (`0b0110`).
    assert_eq!(sub.bridge_forward_frame_raw(0, 0, mac_a, bcast, 64), Ok(0b0110));
    assert_eq!((sub.learned_macs_count(), sub.mac_learns_count(), sub.flood_frames_count()), (1, 1, 1));

    // 2. Unknown unicast `mac_a -> mac_b` on port `0` floods to `{1, 2}` without re-counting `mac_learns`.
    assert_eq!(sub.bridge_forward_frame_raw(0, 0, mac_a, mac_b, 64), Ok(0b0110));
    assert_eq!((sub.mac_learns_count(), sub.flood_frames_count()), (1, 2));

    // 3. Reply `mac_b -> mac_a` on port `1` learns `mac_b -> 1` and forwards unicast strictly to port `0`.
    assert_eq!(sub.bridge_forward_frame_raw(0, 1, mac_b, mac_a, 100), Ok(0b0001));
    assert_eq!((sub.learned_macs_count(), sub.mac_learns_count(), sub.unicast_forwards_count()), (2, 2, 1));

    // 4. Known unicast `mac_a -> mac_b` on port `0` now switches strictly to port `1` (`0b0010`).
    assert_eq!(sub.bridge_forward_frame_raw(0, 0, mac_a, mac_b, 100), Ok(0b0010));
    assert_eq!(sub.unicast_forwards_count(), 2);

    // 5. Hairpin filter: frame on port `0` destined for `mac_a` (also on port `0`) returns `0` egress mask.
    assert_eq!(
        sub.bridge_forward_frame_raw(0, 0, [0x02, 0, 0, 0, 0, 0x0C], mac_a, 60),
        Ok(0)
    );
    assert_eq!((sub.learned_macs_count(), sub.unicast_forwards_count(), sub.flood_frames_count()), (3, 2, 2));

    // 6. Port migration: `mac_b` moving from port `1` to port `2` updates FDB and steers future unicast to `2`.
    assert_eq!(sub.bridge_forward_frame_raw(0, 2, mac_b, mac_a, 60), Ok(0b0001));
    assert_eq!(sub.bridge_forward_frame_raw(0, 0, mac_a, mac_b, 60), Ok(0b0100));
    assert_eq!(sub.bridged_bytes_count(), 64 + 64 + 100 + 100 + 60 + 60 + 60);
}

#[test]
fn test_m132_05_vlan_8021q_push_and_pop_roundtrip_and_bounds() {
    let sub = DlilBridgeVlanSubsystem::new();
    let dst = [0x00, 0x16, 0x3E, 0x10, 0x20, 0x30];
    let src = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
    let untagged = build_eth_frame(dst, src, ETHERTYPE_IPV4, &[0x45u8; 20]);
    assert_eq!(untagged.len(), 34);

    for (vid, pcp) in [(VLAN_ID_MIN, 0u8), (100, 5), (VLAN_ID_MAX, VLAN_PCP_MAX)] {
        let tagged = sub.push_vlan_8021q_tag_raw(&untagged, vid, pcp).unwrap();
        assert_eq!(tagged.len(), 38);
        assert_eq!(&tagged[0..12], &untagged[0..12]);
        assert_eq!(u16::from_be_bytes([tagged[12], tagged[13]]), ETHERTYPE_VLAN_8021Q);
        let expected_tci = ((pcp as u16) << 13) | vid;
        assert_eq!(u16::from_be_bytes([tagged[14], tagged[15]]), expected_tci);
        assert_eq!(&tagged[16..], &untagged[12..]);

        let (popped_vid, popped_pcp, restored) = sub.pop_vlan_8021q_tag_raw(&tagged).unwrap();
        assert_eq!((popped_vid, popped_pcp, restored), (vid, pcp, untagged.clone()));
    }
    assert_eq!((sub.vlan_encaps_count(), sub.vlan_decaps_count()), (3, 3));

    // Reject reserved VLAN IDs `0` and `4095`, out-of-range PCP `>= 8`, and short or untagged frames.
    assert_eq!(sub.push_vlan_8021q_tag_raw(&untagged, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.push_vlan_8021q_tag_raw(&untagged, 4095, 0), Err(Errno::Einval));
    assert_eq!(sub.push_vlan_8021q_tag_raw(&untagged, u16::MAX, 0), Err(Errno::Einval));
    assert_eq!(sub.push_vlan_8021q_tag_raw(&untagged, 10, VLAN_PCP_MAX + 1), Err(Errno::Einval));
    assert_eq!(sub.push_vlan_8021q_tag_raw(&untagged[..13], 10, 0), Err(Errno::Einval));
    assert_eq!(sub.pop_vlan_8021q_tag_raw(&untagged), Err(Errno::Einval));
    assert_eq!(sub.pop_vlan_8021q_tag_raw(&[0u8; 17]), Err(Errno::Einval));
}

#[test]
fn test_m132_06_attach_and_detach_vlan_interface_lifecycle() {
    let sub = DlilBridgeVlanSubsystem::new();

    assert_eq!(sub.attach_vlan_interface_raw(NON_ROOT_EUID, 0, 100, 3, 1), Err(Errno::Eperm));
    assert_eq!(sub.attach_vlan_interface_raw(0, MAX_VLAN_UNITS, 100, 3, 1), Err(Errno::Einval));
    assert_eq!(sub.attach_vlan_interface_raw(0, 0, 0, 3, 1), Err(Errno::Einval));
    assert_eq!(sub.attach_vlan_interface_raw(0, 0, 4095, 3, 1), Err(Errno::Einval));
    assert_eq!(sub.attach_vlan_interface_raw(0, 0, 100, 8, 1), Err(Errno::Einval));

    assert_eq!(sub.attach_vlan_interface_raw(0, 0, 100, 3, 1), Ok(()));
    assert_eq!(sub.attach_vlan_interface_raw(0, 0, 200, 0, 1), Err(Errno::Eexist));
    assert_eq!(sub.vlan_interface_info(0), Some((100, 3, 1)));
    assert_eq!(sub.vlan_interface_info(MAX_VLAN_UNITS), None);
    assert_eq!(sub.active_vlans_count(), 1);

    assert_eq!(sub.detach_vlan_interface_raw(NON_ROOT_EUID, 0), Err(Errno::Eperm));
    assert_eq!(sub.detach_vlan_interface_raw(0, MAX_VLAN_UNITS), Err(Errno::Einval));
    assert_eq!(sub.detach_vlan_interface_raw(0, 0), Ok(()));
    assert_eq!(sub.detach_vlan_interface_raw(0, 0), Err(Errno::Enoent));
    assert_eq!(sub.vlan_interface_info(0), None);
    assert_eq!(sub.active_vlans_count(), 0);
}

#[test]
fn test_m132_07_pair_feth_peers_raw_af_ndrv_virtual_ethernet() {
    let sub = DlilBridgeVlanSubsystem::new();

    assert_eq!(sub.pair_feth_peers_raw(0, 0), Err(Errno::Einval));
    assert_eq!(sub.pair_feth_peers_raw(0, MAX_FETH_UNITS), Err(Errno::Einval));
    assert_eq!(sub.pair_feth_peers_raw(MAX_FETH_UNITS, 1), Err(Errno::Einval));
    assert_eq!(sub.feth_peer_of(MAX_FETH_UNITS), None);

    assert_eq!(sub.pair_feth_peers_raw(0, 1), Ok(()));
    assert_eq!((sub.feth_peer_of(0), sub.feth_peer_of(1), sub.feth_peer_of(2)), (Some(1), Some(0), None));

    // Re-pairing `feth1 <-> feth2` detaches the stale peer reference on `feth0`.
    assert_eq!(sub.pair_feth_peers_raw(1, 2), Ok(()));
    assert_eq!(
        (sub.feth_peer_of(0), sub.feth_peer_of(1), sub.feth_peer_of(2)),
        (None, Some(2), Some(1))
    );
}

#[test]
fn test_m132_08_ioctl_dev_dlil_bridge_cfg_vlan_cfg_and_fwd_test() {
    let sub = DlilBridgeVlanSubsystem::new();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(13280, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(13281, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&root_proc, 0x4D00_0000, 4096);
    let user_va = map_user_rw(&user_proc, 0x4D00_0000, 4096);

    for cmd in [DLIL_IOC_BRIDGE_CFG, DLIL_IOC_VLAN_CFG, DLIL_IOC_BRIDGE_FWD_TEST] {
        assert_eq!(sub.ioctl_dev_dlil(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_dlil(0xDEAD_BEEF, va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, 0xDEAD_0000, &root_proc), Err(Errno::Efault));

    let create_b0 = DlilBridgeCfgWire::new(0, DLIL_BRIDGE_OP_CREATE, 0, 0);
    user_proc.task.vm.lock().write_user_bytes(user_va, &create_b0.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, user_va, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(va, &create_b0.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, va, &root_proc), Ok(0));

    for (port, expected_count) in [(1u32, 1u32), (2, 2)] {
        let add_p = DlilBridgeCfgWire::new(0, DLIL_BRIDGE_OP_ADD_MEMBER_PORT, port, 0);
        root_proc.task.vm.lock().write_user_bytes(va, &add_p.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, va, &root_proc), Ok(0));
        let out = DlilBridgeCfgWire::decode(&read_user_vec(&root_proc, va, 16)).unwrap();
        assert_eq!(out.out_members, expected_count);
    }

    let bad_bop = DlilBridgeCfgWire::new(0, 99, 0, 0);
    root_proc.task.vm.lock().write_user_bytes(va, &bad_bop.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, va, &root_proc), Err(Errno::Einval));

    let vlan_va = va + 0x40;
    let vattach = DlilVlanCfgWire::new(0, DLIL_VLAN_OP_ATTACH, 200, 4, 1);
    user_proc.task.vm.lock().write_user_bytes(user_va, &vattach.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_VLAN_CFG, user_va, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(vlan_va, &vattach.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_VLAN_CFG, vlan_va, &root_proc), Ok(0));
    assert_eq!(sub.vlan_interface_info(0), Some((200, 4, 1)));

    let fwd_va = va + 0x80;
    let mac1 = [0x02, 0x01, 0x02, 0x03, 0x04, 0x01];
    let mac2 = [0x02, 0x01, 0x02, 0x03, 0x04, 0x02];
    let probe1 = DlilBridgeFwdWire::new(0, 1, mac2, mac1, 0);
    root_proc.task.vm.lock().write_user_bytes(fwd_va, &probe1.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_FWD_TEST, fwd_va, &root_proc), Ok(0));
    let out1 = DlilBridgeFwdWire::decode(&read_user_vec(&root_proc, fwd_va, 24)).unwrap();
    assert_eq!(out1.out_egress_mask, 1 << 2);

    let probe2 = DlilBridgeFwdWire::new(0, 2, mac1, mac2, 0);
    root_proc.task.vm.lock().write_user_bytes(fwd_va, &probe2.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_FWD_TEST, fwd_va, &root_proc), Ok(0));
    let out2 = DlilBridgeFwdWire::decode(&read_user_vec(&root_proc, fwd_va, 24)).unwrap();
    assert_eq!(out2.out_egress_mask, 1 << 1);
    assert_eq!(sub.bridged_bytes_count(), (2 * DEFAULT_BRIDGE_FWD_TEST_FRAME_LEN) as u64);

    let vdetach = DlilVlanCfgWire::new(0, DLIL_VLAN_OP_DETACH, 0, 0, 0);
    root_proc.task.vm.lock().write_user_bytes(vlan_va, &vdetach.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_VLAN_CFG, vlan_va, &root_proc), Ok(0));

    let destroy_b0 = DlilBridgeCfgWire::new(0, DLIL_BRIDGE_OP_DESTROY, 0, 0);
    root_proc.task.vm.lock().write_user_bytes(va, &destroy_b0.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dlil(DLIL_IOC_BRIDGE_CFG, va, &root_proc), Ok(0));
    assert_eq!((sub.active_bridges_count(), sub.active_vlans_count()), (0, 0));
}

#[test]
fn test_m132_09_on_process_exit_and_format_summary_telemetry() {
    let sub = DlilBridgeVlanSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_bridges=0 active_vlans=0 learned_macs=0 unicast_fwds=0 floods=0 vlan_encaps=0 vlan_decaps=0"
    );

    sub.create_bridge_raw(0, 0).unwrap();
    sub.bridge_add_member_raw(0, 0).unwrap();
    sub.bridge_add_member_raw(0, 1).unwrap();
    sub.attach_vlan_interface_raw(0, 0, 42, 2, 0).unwrap();

    let mac_a = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x10, 0x00, 0x00, 0x00, 0x02];
    assert_eq!(sub.bridge_forward_frame_raw(0, 0, mac_a, mac_b, 64), Ok(1 << 1));
    assert_eq!(sub.bridge_forward_frame_raw(0, 1, mac_b, mac_a, 64), Ok(1 << 0));

    let eth = build_eth_frame(mac_b, mac_a, ETHERTYPE_IPV4, &[0xAAu8; 16]);
    let tagged = sub.push_vlan_8021q_tag_raw(&eth, 42, 2).unwrap();
    let _ = sub.push_vlan_8021q_tag_raw(&eth, 100, 0).unwrap();
    let _ = sub.pop_vlan_8021q_tag_raw(&tagged).unwrap();

    sub.on_process_exit(13290);

    let expected =
        "active_bridges=1 active_vlans=1 learned_macs=2 unicast_fwds=1 floods=1 vlan_encaps=2 vlan_decaps=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
