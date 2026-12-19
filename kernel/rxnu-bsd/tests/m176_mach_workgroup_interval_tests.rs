//! Stage M176 (`v34.1.0`, Phase XXXVI) — External Host Integration Tests for Darwin 24.2 Mach
//! `os_workgroup` Cooperative Real-Time Thread Group & Parallel `work_interval` Frame Deadline
//! Arena (`/dev/machwg`, `MachWorkgroupMembershipWire` `40B` & `MachWorkIntervalFrameWire` `48B`
//! Codecs, CoreAudio `euid == 0` Privilege Guard, Constant-Time `join_token` Verification,
//! `< 25%` Remaining-Budget Cooperative QoS Boost, `on_process_exit` Teardown, and
//! `sysctl [1, 257]` `kern.mach_workgroup_interval_summary`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_workgroup_interval::*;

const ROOT_EUID: u32 = 0;

const NON_ROOT_EUID: u32 = 501;

fn create_group(
    sub: &MachWorkgroupIntervalSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    wg_type: u32,
    tid: u32,
    target_qos: u32,
) -> Result<MachWorkgroupMembershipWire, Errno> {
    let mut buf = MachWorkgroupMembershipWire::new_create_group(wg_type, tid, target_qos).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MWG_IOC_MEMBERSHIP, &mut buf)?;
    assert_eq!(n, MACH_WG_MEMBERSHIP_WIRE_LEN);
    Ok(MachWorkgroupMembershipWire::decode(&buf).unwrap())
}

fn join_group(
    sub: &MachWorkgroupIntervalSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    wg_id: u32,
    tid: u32,
    join_token: u64,
) -> Result<MachWorkgroupMembershipWire, Errno> {
    let mut buf = MachWorkgroupMembershipWire::new_join_member(wg_id, tid, join_token).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MWG_IOC_MEMBERSHIP, &mut buf)?;
    assert_eq!(n, MACH_WG_MEMBERSHIP_WIRE_LEN);
    Ok(MachWorkgroupMembershipWire::decode(&buf).unwrap())
}

fn leave_group(
    sub: &MachWorkgroupIntervalSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    wg_id: u32,
    tid: u32,
) -> Result<MachWorkgroupMembershipWire, Errno> {
    let mut buf = MachWorkgroupMembershipWire::new_leave_member(wg_id, tid).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MWG_IOC_MEMBERSHIP, &mut buf)?;
    assert_eq!(n, MACH_WG_MEMBERSHIP_WIRE_LEN);
    Ok(MachWorkgroupMembershipWire::decode(&buf).unwrap())
}

fn destroy_group(
    sub: &MachWorkgroupIntervalSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    wg_id: u32,
) -> Result<MachWorkgroupMembershipWire, Errno> {
    let mut buf = MachWorkgroupMembershipWire::new_destroy_group(wg_id).encode();
    let n = sub.ioctl(caller_pid, caller_euid, MWG_IOC_MEMBERSHIP, &mut buf)?;
    assert_eq!(n, MACH_WG_MEMBERSHIP_WIRE_LEN);
    Ok(MachWorkgroupMembershipWire::decode(&buf).unwrap())
}

#[test]
fn test_m176_01_workgroup_interval_constants_types_ops_and_ioctl_codes() {
    assert_eq!(DEV_MACHWG_PATH, "/dev/machwg");
    assert_eq!(KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID, 257);
    assert_eq!(CTL_KERN_MACH_WORKGROUP_INTERVAL_SUMMARY, 257);
    assert_eq!(KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_NAME, "kern.mach_workgroup_interval_summary");
    assert_eq!((MWG_MAX_GROUPS, MWG_MAX_THREADS, MWG_ID_BASE), (32, 32, 0xD101));
    assert_eq!((MWG_QOS_MIN, MWG_QOS_MAX), (1, 63));
    assert_eq!(
        (MWG_TYPE_DEFAULT, MWG_TYPE_COREAUDIO_REALTIME, MWG_TYPE_METAL_FRAME, MWG_TYPE_HID_COMPOSITOR),
        (1, 2, 3, 4)
    );
    assert_eq!(
        (MWG_OP_CREATE_GROUP, MWG_OP_JOIN_MEMBER, MWG_OP_LEAVE_MEMBER, MWG_OP_DESTROY_GROUP),
        (1, 2, 3, 4)
    );
    assert_eq!((MACH_WG_MEMBERSHIP_WIRE_LEN, MachWorkgroupMembershipWire::SIZE), (40, 40));
    assert_eq!((MACH_WI_FRAME_WIRE_LEN, MachWorkIntervalFrameWire::SIZE), (48, 48));
    assert_eq!((MWG_IOC_MEMBERSHIP, MWG_IOC_FRAME_DEADLINE), (0xC028_5701, 0xC030_5702));
    assert!((!is_valid_workgroup_type(0), is_valid_workgroup_type(1), is_valid_workgroup_type(4), !is_valid_workgroup_type(5)) == (true, true, true, true));
    assert!((!is_valid_workgroup_qos(0), is_valid_workgroup_qos(1), is_valid_workgroup_qos(63), !is_valid_workgroup_qos(64)) == (true, true, true, true));
}

#[test]
fn test_m176_02_membership_40b_and_frame_deadline_48b_wire_codecs_exact_offsets() {
    assert_eq!(core::mem::size_of::<MachWorkgroupMembershipWire>(), 40);
    assert_eq!(core::mem::size_of::<MachWorkIntervalFrameWire>(), 48);

    let mut mw = MachWorkgroupMembershipWire::new_create_group(MWG_TYPE_METAL_FRAME, 77, 47);
    mw.wg_id = 0xD109;
    mw.join_token = 0x1122_3344_5566_7788;
    mw.out_member_count = 3;
    mw.out_effective_qos = 47;
    mw.reserved = 0xA5A5_5A5A;
    let mraw = mw.encode();
    assert_eq!(mraw.len(), 40);
    assert_eq!(&mraw[0..4], &MWG_OP_CREATE_GROUP.to_le_bytes());
    assert_eq!(&mraw[4..8], &0xD109u32.to_le_bytes());
    assert_eq!(&mraw[8..12], &MWG_TYPE_METAL_FRAME.to_le_bytes());
    assert_eq!(&mraw[12..16], &77u32.to_le_bytes());
    assert_eq!(&mraw[16..24], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&mraw[24..28], &47u32.to_le_bytes());
    assert_eq!(&mraw[28..32], &3u32.to_le_bytes());
    assert_eq!(&mraw[32..36], &47u32.to_le_bytes());
    assert_eq!(&mraw[36..40], &0xA5A5_5A5Au32.to_le_bytes());
    assert_eq!(MachWorkgroupMembershipWire::decode(&mraw), Some(mw));
    assert_eq!((MachWorkgroupMembershipWire::decode(&mraw[..39]), MachWorkgroupMembershipWire::decode(&[])), (None, None));

    let mut fw = MachWorkIntervalFrameWire::new_frame(0xD102, 144, 1_000_000, 9_333_000, 8_500_000, 1);
    fw.out_on_time = 1;
    fw.out_coop_boosted = 1;
    fw.out_delta_us = 833;
    let fraw = fw.encode();
    assert_eq!(fraw.len(), 48);
    assert_eq!(&fraw[0..4], &0xD102u32.to_le_bytes());
    assert_eq!(&fraw[4..8], &144u32.to_le_bytes());
    assert_eq!(&fraw[8..16], &1_000_000u64.to_le_bytes());
    assert_eq!(&fraw[16..24], &9_333_000u64.to_le_bytes());
    assert_eq!(&fraw[24..32], &8_500_000u64.to_le_bytes());
    assert_eq!(&fraw[32..36], &1u32.to_le_bytes());
    assert_eq!(&fraw[36..40], &1u32.to_le_bytes());
    assert_eq!(&fraw[40..44], &1u32.to_le_bytes());
    assert_eq!(&fraw[44..48], &833u32.to_le_bytes());
    assert_eq!(MachWorkIntervalFrameWire::decode(&fraw), Some(fw));
    assert_eq!((MachWorkIntervalFrameWire::decode(&fraw[..47]), MachWorkIntervalFrameWire::decode(&[])), (None, None));
}

#[test]
fn test_m176_03_create_group_validation_coreaudio_root_guard_and_auto_join() {
    let sub = MachWorkgroupIntervalSubsystem::new();

    for (pid, wgt, qos) in [(0, 1, 31), (17601, 0, 31), (17601, 5, 31), (17601, 1, 0), (17601, 1, 64)] {
        assert_eq!(create_group(&sub, pid, ROOT_EUID, wgt, 1, qos), Err(Errno::Einval));
    }
    assert_eq!(sub.token_denials_count(), 0);

    // Non-root `MWG_TYPE_COREAUDIO_REALTIME (2)` increments `token_denials` and fails with `Eperm`.
    assert_eq!(
        create_group(&sub, 17601, NON_ROOT_EUID, MWG_TYPE_COREAUDIO_REALTIME, 10, 63),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.token_denials_count(), 1);

    // Root `MWG_TYPE_COREAUDIO_REALTIME (2)` with `tid != 0` succeeds (`0xD101`) and auto-joins.
    let ca = create_group(&sub, 17602, ROOT_EUID, MWG_TYPE_COREAUDIO_REALTIME, 10, 63).unwrap();
    assert_eq!((ca.wg_id, ca.out_member_count, ca.out_effective_qos), (MWG_ID_BASE, 1, 63));
    assert_ne!(ca.join_token, 0);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (1, 1));

    // Unprivileged `MWG_TYPE_METAL_FRAME (3)` with `tid == 0` creates an initially empty group (`0xD102`).
    let mtl = create_group(&sub, 17601, NON_ROOT_EUID, MWG_TYPE_METAL_FRAME, 0, 47).unwrap();
    assert_eq!((mtl.wg_id, mtl.out_member_count, mtl.out_effective_qos), (MWG_ID_BASE + 1, 0, 47));
    assert_ne!(mtl.join_token, 0);
    assert_ne!(mtl.join_token, ca.join_token);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (2, 1));
}

#[test]
fn test_m176_04_32_group_and_32_member_capacity_enomem_ceilings() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let owner_pid = 17610;

    let g0 = create_group(&sub, owner_pid, NON_ROOT_EUID, MWG_TYPE_DEFAULT, 1, 37).unwrap();
    assert_eq!((g0.wg_id, g0.out_member_count), (MWG_ID_BASE, 1));

    for tid in 2..=(MWG_MAX_THREADS as u32) {
        let j = join_group(&sub, owner_pid, NON_ROOT_EUID, g0.wg_id, tid, g0.join_token).unwrap();
        assert_eq!((j.out_member_count, j.out_effective_qos), (tid, 37));
    }
    assert_eq!(join_group(&sub, owner_pid, NON_ROOT_EUID, g0.wg_id, 33, g0.join_token), Err(Errno::Enomem));

    assert_eq!(leave_group(&sub, owner_pid, NON_ROOT_EUID, g0.wg_id, 2).unwrap().out_member_count, 31);
    assert_eq!(
        join_group(&sub, owner_pid, NON_ROOT_EUID, g0.wg_id, 33, g0.join_token).unwrap().out_member_count,
        32
    );

    for idx in 1..MWG_MAX_GROUPS {
        let g = create_group(&sub, owner_pid + (idx as u32), NON_ROOT_EUID, MWG_TYPE_HID_COMPOSITOR, 0, 45).unwrap();
        assert_eq!(g.wg_id, MWG_ID_BASE + (idx as u32));
    }
    assert_eq!(sub.active_groups_count(), MWG_MAX_GROUPS);
    assert_eq!(create_group(&sub, 17699, NON_ROOT_EUID, MWG_TYPE_DEFAULT, 0, 20), Err(Errno::Enomem));
}

#[test]
fn test_m176_05_cross_process_join_token_constant_time_auth_leave_and_destroy() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let (server_pid, client_pid, rogue_pid) = (17620u32, 17621u32, 17622u32);

    let grp = create_group(&sub, server_pid, NON_ROOT_EUID, MWG_TYPE_HID_COMPOSITOR, 100, 54).unwrap();

    // Wrong `join_token` (including 1-bit flip) increments `token_denials` and returns `Eperm`.
    assert_eq!(join_group(&sub, rogue_pid, ROOT_EUID, grp.wg_id, 200, grp.join_token ^ 1), Err(Errno::Eperm));
    assert_eq!(join_group(&sub, rogue_pid, NON_ROOT_EUID, grp.wg_id, 200, 0), Err(Errno::Eperm));
    assert_eq!(sub.token_denials_count(), 2);

    let joined = join_group(&sub, client_pid, NON_ROOT_EUID, grp.wg_id, 201, grp.join_token).unwrap();
    assert_eq!((joined.out_member_count, joined.out_effective_qos), (2, 54));

    // Non-creator non-root cannot destroy `grp.wg_id` (`token_denials++` & `Eperm`), even if a member.
    assert_eq!(destroy_group(&sub, client_pid, NON_ROOT_EUID, grp.wg_id), Err(Errno::Eperm));
    assert_eq!(destroy_group(&sub, rogue_pid, NON_ROOT_EUID, grp.wg_id), Err(Errno::Eperm));
    assert_eq!(sub.token_denials_count(), 4);

    assert_eq!(leave_group(&sub, client_pid, NON_ROOT_EUID, grp.wg_id, 201).unwrap().out_member_count, 1);
    assert_eq!(leave_group(&sub, client_pid, NON_ROOT_EUID, grp.wg_id, 201), Err(Errno::Enoent));

    destroy_group(&sub, server_pid, NON_ROOT_EUID, grp.wg_id).unwrap();
    assert_eq!(sub.active_groups_count(), 0);

    let grp2 = create_group(&sub, server_pid, NON_ROOT_EUID, MWG_TYPE_DEFAULT, 101, 31).unwrap();
    destroy_group(&sub, rogue_pid, ROOT_EUID, grp2.wg_id).unwrap();
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (0, 0));
}
