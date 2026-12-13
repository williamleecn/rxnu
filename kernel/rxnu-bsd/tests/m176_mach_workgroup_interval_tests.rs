//! Stage M176 (`v34.1.0`, Phase XXXVI) — External Host Integration Tests for Darwin 24.2 Mach
//! `os_workgroup` Cooperative Real-Time Thread Group & Parallel `work_interval` Frame Deadline
//! Arena (`/dev/machwg`, `MachWorkgroupMembershipWire` `40B` & `MachWorkIntervalFrameWire` `48B`
//! Codecs, CoreAudio `euid == 0` Privilege Guard, Constant-Time `join_token` Verification,
//! `< 25%` Remaining-Budget Cooperative QoS Boost, `on_process_exit` Teardown, and
//! `sysctl [1, 257]` `kern.mach_workgroup_interval_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_workgroup_interval::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

#[allow(clippy::too_many_arguments)]
fn report_frame(
    sub: &MachWorkgroupIntervalSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    wg_id: u32,
    frame_seq: u32,
    start_ns: u64,
    deadline_ns: u64,
    finish_ns: u64,
    consumer_waiting: u32,
) -> Result<MachWorkIntervalFrameWire, Errno> {
    let mut buf = MachWorkIntervalFrameWire::new_frame(
        wg_id,
        frame_seq,
        start_ns,
        deadline_ns,
        finish_ns,
        consumer_waiting,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MWG_IOC_FRAME_DEADLINE, &mut buf)?;
    assert_eq!(n, MACH_WI_FRAME_WIRE_LEN);
    Ok(MachWorkIntervalFrameWire::decode(&buf).unwrap())
}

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
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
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

#[test]
fn test_m176_06_frame_deadline_on_time_25_percent_coop_boost_threshold() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let (metal_pid, worker_pid) = (17630u32, 17631u32);

    let grp = create_group(&sub, metal_pid, NON_ROOT_EUID, MWG_TYPE_METAL_FRAME, 0, 50).unwrap();
    join_group(&sub, worker_pid, NON_ROOT_EUID, grp.wg_id, 11, grp.join_token).unwrap();

    // 16_000_000 ns budget -> 25% boundary is 4_000_000 ns (4000 us).
    // Frame 1: exactly 25% remaining (`rem_ns * 4 == budget_ns`) -> NOT boosted (`0`).
    let f1 = report_frame(&sub, metal_pid, NON_ROOT_EUID, grp.wg_id, 1, 10_000_000, 26_000_000, 22_000_000, 1).unwrap();
    assert_eq!((f1.out_on_time, f1.out_coop_boosted, f1.out_delta_us), (1, 0, 4000));

    // Frame 2: `< 25%` remaining (`3_999_000 ns`) AND `consumer_waiting = 1` -> boosted (`1`)!
    let f2 = report_frame(&sub, worker_pid, NON_ROOT_EUID, grp.wg_id, 2, 30_000_000, 46_000_000, 42_001_000, 1).unwrap();
    assert_eq!((f2.out_on_time, f2.out_coop_boosted, f2.out_delta_us), (1, 1, 3999));

    // Frame 3: `< 25%` remaining (`1_000_000 ns`) BUT `consumer_waiting = 0` -> NOT boosted (`0`).
    let f3 = report_frame(&sub, worker_pid, NON_ROOT_EUID, grp.wg_id, 3, 50_000_000, 66_000_000, 65_000_000, 0).unwrap();
    assert_eq!((f3.out_on_time, f3.out_coop_boosted, f3.out_delta_us), (1, 0, 1000));

    // Frame 4: `finish_ns == deadline_ns` (`rem_ns = 0 < 25%`) with `consumer_waiting = 2` -> boosted (`1`).
    let f4 = report_frame(&sub, metal_pid, NON_ROOT_EUID, grp.wg_id, 4, 70_000_000, 86_000_000, 86_000_000, 2).unwrap();
    assert_eq!((f4.out_on_time, f4.out_coop_boosted, f4.out_delta_us), (1, 1, 0));
    assert_eq!((sub.frames_on_time_count(), sub.deadline_misses_count()), (4, 0));
}

#[test]
fn test_m176_07_frame_deadline_misses_overrun_delta_and_unauthorized_eperm() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let (owner_pid, outsider_pid) = (17640u32, 17641u32);
    let grp = create_group(&sub, owner_pid, NON_ROOT_EUID, MWG_TYPE_METAL_FRAME, 1, 48).unwrap();

    let miss_wait = report_frame(&sub, owner_pid, NON_ROOT_EUID, grp.wg_id, 10, 100_000_000, 108_333_000, 111_083_000, 1).unwrap();
    assert_eq!((miss_wait.out_on_time, miss_wait.out_coop_boosted, miss_wait.out_delta_us), (0, 1, 2750));

    let miss_idle = report_frame(&sub, owner_pid, NON_ROOT_EUID, grp.wg_id, 11, 120_000_000, 128_000_000, 128_500_000, 0).unwrap();
    assert_eq!((miss_idle.out_on_time, miss_idle.out_coop_boosted, miss_idle.out_delta_us), (0, 0, 500));
    assert_eq!(sub.deadline_misses_count(), 2);

    assert_eq!(
        report_frame(&sub, outsider_pid, NON_ROOT_EUID, grp.wg_id, 12, 130_000_000, 140_000_000, 135_000_000, 1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.token_denials_count(), 1);

    let root_ok = report_frame(&sub, outsider_pid, ROOT_EUID, grp.wg_id, 12, 130_000_000, 140_000_000, 135_000_000, 0).unwrap();
    assert_eq!((root_ok.out_on_time, root_ok.out_delta_us), (1, 5000));
    assert_eq!(sub.group_metadata(grp.wg_id), Some((MWG_TYPE_METAL_FRAME, 48, 12, 5_000_000)));
}

#[test]
fn test_m176_08_error_matrix_einval_enoent_enotty_and_short_buffers() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let pid = 17650;
    let grp = create_group(&sub, pid, NON_ROOT_EUID, MWG_TYPE_DEFAULT, 1, 31).unwrap();

    assert_eq!(join_group(&sub, 0, NON_ROOT_EUID, grp.wg_id, 2, grp.join_token), Err(Errno::Einval));
    assert_eq!(join_group(&sub, pid, NON_ROOT_EUID, grp.wg_id, 0, grp.join_token), Err(Errno::Einval));
    assert_eq!(join_group(&sub, pid, NON_ROOT_EUID, 0xFFFF, 2, grp.join_token), Err(Errno::Enoent));
    assert_eq!(leave_group(&sub, pid, NON_ROOT_EUID, 0xFFFF, 1), Err(Errno::Enoent));
    assert_eq!(destroy_group(&sub, pid, NON_ROOT_EUID, 0xFFFF), Err(Errno::Enoent));

    assert_eq!(report_frame(&sub, pid, NON_ROOT_EUID, grp.wg_id, 0, 100, 200, 150, 0), Err(Errno::Einval));
    assert_eq!(report_frame(&sub, pid, NON_ROOT_EUID, 0xFFFF, 1, 100, 200, 150, 0), Err(Errno::Enoent));
    assert_eq!(report_frame(&sub, pid, NON_ROOT_EUID, grp.wg_id, 1, 200, 200, 200, 0), Err(Errno::Einval));
    assert_eq!(report_frame(&sub, pid, NON_ROOT_EUID, grp.wg_id, 1, 200, 100, 200, 0), Err(Errno::Einval));
    assert_eq!(report_frame(&sub, pid, NON_ROOT_EUID, grp.wg_id, 1, 200, 300, 199, 0), Err(Errno::Einval));

    let mut short_40 = [0u8; 39];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MWG_IOC_MEMBERSHIP, &mut short_40), Err(Errno::Einval));
    let mut short_48 = [0u8; 47];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MWG_IOC_FRAME_DEADLINE, &mut short_48), Err(Errno::Einval));

    let mut bad_op = MachWorkgroupMembershipWire::zeroed();
    bad_op.op = 77;
    let mut bad_op_buf = bad_op.encode();
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MWG_IOC_MEMBERSHIP, &mut bad_op_buf), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_op_buf), Err(Errno::Enotty));
}

#[test]
fn test_m176_09_on_process_exit_member_scrubbing_and_empty_creator_group_reaping() {
    let sub = MachWorkgroupIntervalSubsystem::new();
    let (pid_solo, pid_host, pid_guest) = (17660u32, 17661u32, 17662u32);

    let g_solo = create_group(&sub, pid_solo, NON_ROOT_EUID, MWG_TYPE_DEFAULT, 1, 31).unwrap();
    join_group(&sub, pid_solo, NON_ROOT_EUID, g_solo.wg_id, 2, g_solo.join_token).unwrap();

    let g_shared = create_group(&sub, pid_host, NON_ROOT_EUID, MWG_TYPE_HID_COMPOSITOR, 10, 55).unwrap();
    join_group(&sub, pid_guest, NON_ROOT_EUID, g_shared.wg_id, 20, g_shared.join_token).unwrap();

    let g_host_empty = create_group(&sub, pid_host, NON_ROOT_EUID, MWG_TYPE_METAL_FRAME, 0, 46).unwrap();

    sub.on_process_exit(0);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (3, 4));

    sub.on_process_exit(pid_solo);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (2, 2));
    assert_eq!(sub.group_metadata(g_solo.wg_id), None);
    assert!(sub.group_metadata(g_host_empty.wg_id).is_some());

    // `pid_host` exits -> `g_host_empty` is empty so destroyed; `g_shared` still has `pid_guest` so survives!
    sub.on_process_exit(pid_host);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (1, 1));
    assert_eq!(sub.group_metadata(g_host_empty.wg_id), None);
    assert!(sub.group_metadata(g_shared.wg_id).is_some());

    report_frame(&sub, pid_guest, NON_ROOT_EUID, g_shared.wg_id, 1, 1_000, 9_000, 5_000, 0).unwrap();
    sub.on_process_exit(pid_guest);
    assert_eq!((sub.active_groups_count(), sub.active_members_count()), (0, 0));
}

#[test]
fn test_m176_10_global_singleton_sysctl_257_summary_dev_machwg_read_poll_and_user_va_ioctl() {
    GLOBAL_MACH_WORKGROUP_INTERVAL.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_WORKGROUP_INTERVAL.format_sysctl_summary(),
        "active_groups=0 active_members=0 frames_on_time=0 deadline_misses=0 token_denials=0"
    );

    let vfs = RamFs::new(false);
    let proc_root = BsdProcess::spawn_new(17680, ROOT_EUID, Arc::clone(&vfs), false);
    let proc_user = BsdProcess::spawn_new(17681, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_va = map_user_rw(&proc_root, 0x5700_0000, 4096);
    let user_va = map_user_rw(&proc_user, 0x5700_0000, 4096);

    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_MEMBERSHIP, 0, &proc_root), Err(Errno::Efault));
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(0xCAFE_BABE, root_va, &proc_root), Err(Errno::Enotty));

    write_user_slice(&proc_root, root_va, &MachWorkgroupMembershipWire::new_create_group(MWG_TYPE_COREAUDIO_REALTIME, 1, 63).encode());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_MEMBERSHIP, root_va, &proc_root), Ok(0));
    let created = MachWorkgroupMembershipWire::decode(&read_user_vec(&proc_root, root_va, 40)).unwrap();
    assert_eq!((created.wg_id, created.out_member_count, created.out_effective_qos), (MWG_ID_BASE, 1, 63));

    write_user_slice(&proc_user, user_va, &MachWorkgroupMembershipWire::new_join_member(created.wg_id, 7, created.join_token ^ 0xFF).encode());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_MEMBERSHIP, user_va, &proc_user), Err(Errno::Eperm));

    write_user_slice(&proc_user, user_va, &MachWorkgroupMembershipWire::new_join_member(created.wg_id, 7, created.join_token).encode());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_MEMBERSHIP, user_va, &proc_user), Ok(0));

    write_user_slice(&proc_user, user_va + 0x80, &MachWorkIntervalFrameWire::new_frame(created.wg_id, 1, 0, 10_000_000, 8_500_000, 1).encode());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_FRAME_DEADLINE, user_va + 0x80, &proc_user), Ok(0));
    let f_ok = MachWorkIntervalFrameWire::decode(&read_user_vec(&proc_user, user_va + 0x80, 48)).unwrap();
    assert_eq!((f_ok.out_on_time, f_ok.out_coop_boosted, f_ok.out_delta_us), (1, 1, 1500));

    write_user_slice(&proc_root, root_va + 0x80, &MachWorkIntervalFrameWire::new_frame(created.wg_id, 2, 10_000_000, 20_000_000, 21_200_000, 1).encode());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.ioctl_dev_machwg(MWG_IOC_FRAME_DEADLINE, root_va + 0x80, &proc_root), Ok(0));

    let expected = "active_groups=1 active_members=2 frames_on_time=1 deadline_misses=1 token_denials=1";
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.telemetry_summary(), expected);

    let status = GLOBAL_MACH_WORKGROUP_INTERVAL.format_status();
    assert!(status.contains(expected));
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_WORKGROUP_INTERVAL.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_WORKGROUP_INTERVAL.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_WORKGROUP_INTERVAL.reset_for_test();
}
