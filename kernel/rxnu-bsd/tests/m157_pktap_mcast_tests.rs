//! Stage M157 (`v30.2.0`, Phase XXXII) — External Host Integration Tests for Darwin `pktap`
//! (`DLT_PKTAP = 258`, `PKTAP_HDR_LEN_V2 = 108` Process / Effective-PID / UUID / `IFCQ`
//! Traffic-Class BPF Attribution Tap), Dual-Stack `IGMPv3` (`AF_INET_DARWIN = 2`) & `MLDv2`
//! (`AF_INET6_DARWIN = 30`) RFC 3376 / RFC 3810 `MCAST_INCLUDE` / `MCAST_EXCLUDE`
//! Source-Specific Multicast (`SSM`) Filter Engine (`/dev/pktap`), `PktapCaptureWire` (`32B`) &
//! `McastSsmFilterWire` (`32B`) Codecs, Owner-PID Exit Reaping, and `sysctl [1, 238]`
//! (`kern.pktap_mcast_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pktap_mcast::*;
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

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m157_01_pktap_mcast_constants_and_ioctl_codes() {
    assert_eq!(DEV_PKTAP_PATH, "/dev/pktap");
    assert_eq!(KERN_PKTAP_MCAST_SUMMARY_OID, 238);
    assert_eq!(DLT_PKTAP, 258);
    assert_eq!((PKTAP_HDR_LEN_V2, PKTAP_HDR_LEN), (108, 108));
    assert_eq!((PKTAP_DIR_IN, PKTAP_DIR_OUT), (1, 2));
    assert_eq!((MCAST_INCLUDE, MCAST_EXCLUDE), (1, 2));
    assert_eq!((AF_INET_DARWIN, AF_INET6_DARWIN), (2, 30));
    assert_eq!((SSM_OP_SET_SOURCE, SSM_OP_CHECK_DELIVER, SSM_OP_LEAVE_GROUP), (1, 2, 3));
    assert_eq!((PKTAP_CAPTURE_WIRE_LEN, MCAST_SSM_FILTER_WIRE_LEN), (32, 32));
    assert_eq!((PKTAP_IOC_TAP_PACKET, PKTAP_IOC_SSM_GROUP), (0xC020_5001, 0xC020_5002));
}

#[test]
fn test_m157_02_pktap_capture_32b_and_mcast_ssm_filter_32b_wire_codecs() {
    assert_eq!((PktapCaptureWire::SIZE, core::mem::size_of::<PktapCaptureWire>()), (32, 32));
    assert_eq!((McastSsmFilterWire::SIZE, core::mem::size_of::<McastSsmFilterWire>()), (32, 32));

    let uuid_pfx = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let tap = PktapCaptureWire::new(
        3,
        AF_INET6_DARWIN as u8,
        PKTAP_DIR_OUT,
        15702,
        8,
        1420,
        uuid_pfx,
        PKTAP_HDR_LEN_V2,
        DLT_PKTAP,
    );
    let tap_raw = tap.encode();
    assert_eq!(tap_raw.len(), 32);
    assert_eq!(&tap_raw[0..2], &3u16.to_le_bytes());
    assert_eq!((tap_raw[2], tap_raw[3]), (30, PKTAP_DIR_OUT));
    assert_eq!(&tap_raw[4..8], &15702u32.to_le_bytes());
    assert_eq!(&tap_raw[8..12], &8u32.to_le_bytes());
    assert_eq!(&tap_raw[12..16], &1420u32.to_le_bytes());
    assert_eq!(&tap_raw[16..24], &uuid_pfx);
    assert_eq!(&tap_raw[24..28], &PKTAP_HDR_LEN_V2.to_le_bytes());
    assert_eq!(&tap_raw[28..32], &DLT_PKTAP.to_le_bytes());
    assert_eq!(PktapCaptureWire::decode(&tap_raw), Some(tap));
    assert_eq!(
        PktapCaptureWire::decode(&PktapCaptureWire::default().encode()),
        Some(PktapCaptureWire::default())
    );
    assert_eq!((PktapCaptureWire::decode(&tap_raw[..31]), PktapCaptureWire::decode(&[])), (None, None));

    let grp = [232, 10, 20, 30, 0, 0, 0, 1];
    let src = [192, 0, 2, 15, 0, 0, 0, 1];
    let ssm = McastSsmFilterWire::new(SSM_OP_CHECK_DELIVER, MCAST_INCLUDE, AF_INET_DARWIN, 4, grp, src, 1, 2);
    let ssm_raw = ssm.encode();
    assert_eq!(ssm_raw.len(), 32);
    assert_eq!((ssm_raw[0], ssm_raw[1]), (SSM_OP_CHECK_DELIVER, MCAST_INCLUDE));
    assert_eq!(&ssm_raw[2..4], &AF_INET_DARWIN.to_le_bytes());
    assert_eq!(&ssm_raw[4..8], &4u32.to_le_bytes());
    assert_eq!(&ssm_raw[8..16], &grp);
    assert_eq!(&ssm_raw[16..24], &src);
    assert_eq!(&ssm_raw[24..28], &1u32.to_le_bytes());
    assert_eq!(&ssm_raw[28..32], &2u32.to_le_bytes());
    assert_eq!(McastSsmFilterWire::decode(&ssm_raw), Some(ssm));
    assert_eq!(
        McastSsmFilterWire::decode(&McastSsmFilterWire::default().encode()),
        Some(McastSsmFilterWire::default())
    );
    assert_eq!((McastSsmFilterWire::decode(&ssm_raw[..31]), McastSsmFilterWire::decode(&[])), (None, None));
}

#[test]
fn test_m157_03_capture_pktap_frame_raw_attribution_snapshot_and_validation() {
    let sub = PktapMcastSubsystem::new();
    assert_eq!(sub.last_captured_frame(), None);

    // Zero pid, zero if_index, zero payload_len, or invalid direction return `Einval`.
    assert_eq!(sub.capture_pktap_frame_raw(0, 0, 1, 2, PKTAP_DIR_IN, 0, 64), Err(Errno::Einval));
    assert_eq!(sub.capture_pktap_frame_raw(15730, 0, 0, 2, PKTAP_DIR_IN, 0, 64), Err(Errno::Einval));
    assert_eq!(sub.capture_pktap_frame_raw(15730, 0, 1, 2, PKTAP_DIR_IN, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.capture_pktap_frame_raw(15730, 0, 1, 2, 0, 0, 64), Err(Errno::Einval));
    assert_eq!(sub.capture_pktap_frame_raw(15730, 0, 1, 2, 3, 0, 64), Err(Errno::Einval));
    assert_eq!((sub.pktap_frames_count(), sub.pktap_bytes_count()), (0, 0));

    // `effective_pid == 0` falls back to `pid` in `PktapFrameSnapshot`.
    assert_eq!(
        sub.capture_pktap_frame_raw(15730, 0, 1, AF_INET_DARWIN as u8, PKTAP_DIR_IN, 2, 512),
        Ok((PKTAP_HDR_LEN_V2, DLT_PKTAP))
    );
    let snap1 = sub.last_captured_frame().unwrap();
    assert_eq!((snap1.pid, snap1.effective_pid, snap1.if_index), (15730, 15730, 1));
    assert_eq!((snap1.protocol_family, snap1.direction, snap1.svc_class, snap1.payload_len), (2, PKTAP_DIR_IN, 2, 512));

    // Delegated `effective_pid != 0` attributes to `effective_pid`.
    assert_eq!(
        sub.capture_pktap_frame_raw(15730, 15799, 2, AF_INET6_DARWIN as u8, PKTAP_DIR_OUT, 8, 1024),
        Ok((PKTAP_HDR_LEN_V2, DLT_PKTAP))
    );
    let snap2 = sub.last_captured_frame().unwrap();
    assert_eq!((snap2.pid, snap2.effective_pid, snap2.payload_len), (15730, 15799, 1024));
    assert_eq!((sub.pktap_frames_count(), sub.pktap_bytes_count()), (2, 1536));
}

#[test]
fn test_m157_04_update_ssm_group_filter_raw_validation_and_dual_stack_ipv4_ipv6() {
    let sub = PktapMcastSubsystem::new();
    let grp4 = [232, 1, 1, 1, 0, 0, 0, 0];
    let src4 = [198, 51, 100, 10, 0, 0, 0, 0];

    for (pid, ifx, af, mode, grp, src) in [
        (0, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp4, src4),
        (15740, 0, AF_INET_DARWIN, MCAST_INCLUDE, grp4, src4),
        (15740, 1, 99, MCAST_INCLUDE, grp4, src4),
        (15740, 1, AF_INET_DARWIN, 0, grp4, src4),
        (15740, 1, AF_INET_DARWIN, 3, grp4, src4),
        (15740, 1, AF_INET_DARWIN, MCAST_INCLUDE, [0; 8], src4),
        (15740, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp4, [0; 8]),
    ] {
        assert_eq!(
            sub.update_ssm_group_filter_raw(pid, ifx, af, mode, grp, src),
            Err(Errno::Einval)
        );
    }
    assert_eq!((sub.active_ssm_groups_count(), sub.mcast_reports_count()), (0, 0));

    // Join IPv4 (`AF_INET_DARWIN = 2`, IGMPv3) and IPv6 (`AF_INET6_DARWIN = 30`, MLDv2) SSM groups.
    let grp6 = [0xFF, 0x3E, 0, 0, 0, 0, 0x15, 0x74];
    let src6 = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0x01];
    assert_eq!(sub.update_ssm_group_filter_raw(15740, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp4, src4), Ok(1));
    assert_eq!(sub.update_ssm_group_filter_raw(15740, 2, AF_INET6_DARWIN, MCAST_EXCLUDE, grp6, src6), Ok(2));
    assert_eq!((sub.active_ssm_groups_count(), sub.mcast_reports_count()), (2, 2));
}

#[test]
fn test_m157_05_evaluate_ssm_delivery_raw_include_vs_exclude_and_mode_transition() {
    let sub = PktapMcastSubsystem::new();
    let grp_v4 = [232, 5, 6, 7, 0, 0, 0, 0];
    let src_a = [10, 0, 0, 1, 0, 0, 0, 0];
    let src_b = [10, 0, 0, 2, 0, 0, 0, 0];
    let src_c = [10, 0, 0, 3, 0, 0, 0, 0];

    // Unsubscribed group drops delivery and increments `ssm_filtered_drops_count()`.
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp_v4, src_a));
    assert_eq!((sub.ssm_allowed_count(), sub.ssm_filtered_drops_count()), (0, 1));

    // `MCAST_INCLUDE` over `AF_INET_DARWIN` (`{src_a, src_b}`): allows `src_a` & `src_b`, drops `src_c`.
    assert_eq!(sub.update_ssm_group_filter_raw(15750, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp_v4, src_a), Ok(1));
    assert_eq!(sub.update_ssm_group_filter_raw(15750, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp_v4, src_b), Ok(1));
    assert!(sub.evaluate_ssm_delivery_raw(1, grp_v4, src_a));
    assert!(sub.evaluate_ssm_delivery_raw(1, grp_v4, src_b));
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp_v4, src_c));

    // Switching `(1, grp_v4)` from `MCAST_INCLUDE` to `MCAST_EXCLUDE` (`{src_b}`) clears prior set.
    assert_eq!(sub.update_ssm_group_filter_raw(15750, 1, AF_INET_DARWIN, MCAST_EXCLUDE, grp_v4, src_b), Ok(1));
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp_v4, src_b));
    assert!(sub.evaluate_ssm_delivery_raw(1, grp_v4, src_a));
    assert!(sub.evaluate_ssm_delivery_raw(1, grp_v4, src_c));

    // `MCAST_INCLUDE` & `MCAST_EXCLUDE` over `AF_INET6_DARWIN` (`MLDv2`).
    let grp_v6 = [0xFF, 0x38, 0, 0, 0, 0, 0, 0x55];
    let v6_good = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0x11];
    let v6_bad = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0x22];
    assert_eq!(sub.update_ssm_group_filter_raw(15750, 2, AF_INET6_DARWIN, MCAST_INCLUDE, grp_v6, v6_good), Ok(2));
    assert!(sub.evaluate_ssm_delivery_raw(2, grp_v6, v6_good));
    assert!(!sub.evaluate_ssm_delivery_raw(2, grp_v6, v6_bad));
    assert_eq!(sub.update_ssm_group_filter_raw(15750, 2, AF_INET6_DARWIN, MCAST_EXCLUDE, grp_v6, v6_bad), Ok(2));
    assert!(sub.evaluate_ssm_delivery_raw(2, grp_v6, v6_good));
    assert!(!sub.evaluate_ssm_delivery_raw(2, grp_v6, v6_bad));

    assert_eq!((sub.ssm_allowed_count(), sub.ssm_filtered_drops_count()), (6, 5));
}

#[test]
fn test_m157_06_leave_ssm_group_raw_emits_report_and_enoent_on_duplicate_leave() {
    let sub = PktapMcastSubsystem::new();
    let grp = [239, 255, 1, 1, 0, 0, 0, 0];
    let src = [172, 16, 0, 1, 0, 0, 0, 0];

    assert_eq!(sub.leave_ssm_group_raw(15760, 1, grp), Err(Errno::Enoent));
    assert_eq!(sub.update_ssm_group_filter_raw(15760, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp, src), Ok(1));
    assert_eq!((sub.active_ssm_groups_count(), sub.mcast_reports_count()), (1, 1));

    assert_eq!(sub.leave_ssm_group_raw(15760, 1, grp), Ok(()));
    assert_eq!((sub.active_ssm_groups_count(), sub.mcast_reports_count()), (0, 2));
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp, src));
    assert_eq!(sub.leave_ssm_group_raw(15760, 1, grp), Err(Errno::Enoent));
}

#[test]
fn test_m157_07_on_process_exit_reaps_only_exiting_pid_ssm_memberships() {
    let sub = PktapMcastSubsystem::new();
    let (pid_exit, pid_alive) = (15770u32, 15771u32);
    let grp1 = [232, 7, 7, 1, 0, 0, 0, 0];
    let grp2 = [0xFF, 0x3E, 0, 0, 0, 0, 0, 2];
    let grp3 = [232, 7, 7, 3, 0, 0, 0, 0];
    let src = [192, 0, 2, 77, 0, 0, 0, 0];

    sub.update_ssm_group_filter_raw(pid_exit, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp1, src).unwrap();
    sub.update_ssm_group_filter_raw(pid_exit, 2, AF_INET6_DARWIN, MCAST_EXCLUDE, grp2, src).unwrap();
    sub.update_ssm_group_filter_raw(pid_alive, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp3, src).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_ssm_groups_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_ssm_groups_count(), 1);
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp1, src));
    assert!(sub.evaluate_ssm_delivery_raw(1, grp3, src));
}

#[test]
fn test_m157_08_ioctl_dev_pktap_tap_packet_and_ssm_group_lifecycle() {
    let sub = PktapMcastSubsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(15780, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc, 0x5000_0000, 4096);

    for cmd in [PKTAP_IOC_TAP_PACKET, PKTAP_IOC_SSM_GROUP] {
        assert_eq!(sub.ioctl_dev_pktap(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_pktap(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_TAP_PACKET, 0xDEAD_0000, &proc), Err(Errno::Efault));

    let tap_req = PktapCaptureWire::new(1, 2, PKTAP_DIR_OUT, 0, 7, 780, [0u8; 8], 0, 0);
    write_user_slice(&proc, va, &tap_req.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_TAP_PACKET, va, &proc), Ok(0));
    let tap_out = PktapCaptureWire::decode(&read_user_vec(&proc, va, 32)).unwrap();
    assert_eq!((tap_out.effective_pid, tap_out.out_hdr_len, tap_out.out_dlt), (15780, PKTAP_HDR_LEN_V2, DLT_PKTAP));
    assert_ne!(tap_out.proc_uuid_prefix, [0u8; 8]);

    let custom_uuid = [1, 5, 7, 8, 0xCA, 0xFE, 0xBA, 0xBE];
    let tap_custom = PktapCaptureWire::new(2, 30, PKTAP_DIR_IN, 15781, 9, 220, custom_uuid, 0, 0);
    write_user_slice(&proc, va + 0x40, &tap_custom.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_TAP_PACKET, va + 0x40, &proc), Ok(0));
    assert_eq!(sub.last_captured_frame().unwrap().proc_uuid_prefix, custom_uuid);

    let grp = [0xFF, 0x3E, 0, 0, 0, 0, 0xAB, 0xCD];
    let src_ok = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0x01];
    let src_no = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0x02];

    let set_req = McastSsmFilterWire::new(SSM_OP_SET_SOURCE, MCAST_INCLUDE, AF_INET6_DARWIN, 3, grp, src_ok, 0, 0);
    write_user_slice(&proc, va + 0x80, &set_req.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_SSM_GROUP, va + 0x80, &proc), Ok(0));
    let set_out = McastSsmFilterWire::decode(&read_user_vec(&proc, va + 0x80, 32)).unwrap();
    assert_eq!(set_out.out_active_groups, 1);

    let chk_ok = McastSsmFilterWire::new(SSM_OP_CHECK_DELIVER, MCAST_INCLUDE, AF_INET6_DARWIN, 3, grp, src_ok, 0, 0);
    write_user_slice(&proc, va + 0xC0, &chk_ok.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_SSM_GROUP, va + 0xC0, &proc), Ok(0));
    let chk_ok_out = McastSsmFilterWire::decode(&read_user_vec(&proc, va + 0xC0, 32)).unwrap();
    assert_eq!((chk_ok_out.out_allowed, chk_ok_out.out_active_groups), (1, 1));

    let chk_no = McastSsmFilterWire::new(SSM_OP_CHECK_DELIVER, MCAST_INCLUDE, AF_INET6_DARWIN, 3, grp, src_no, 99, 0);
    write_user_slice(&proc, va + 0x100, &chk_no.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_SSM_GROUP, va + 0x100, &proc), Ok(0));
    let chk_no_out = McastSsmFilterWire::decode(&read_user_vec(&proc, va + 0x100, 32)).unwrap();
    assert_eq!((chk_no_out.out_allowed, chk_no_out.out_active_groups), (0, 1));

    let leave_req = McastSsmFilterWire::new(SSM_OP_LEAVE_GROUP, MCAST_INCLUDE, AF_INET6_DARWIN, 3, grp, [0u8; 8], 0, 9);
    write_user_slice(&proc, va + 0x140, &leave_req.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_SSM_GROUP, va + 0x140, &proc), Ok(0));
    let leave_out = McastSsmFilterWire::decode(&read_user_vec(&proc, va + 0x140, 32)).unwrap();
    assert_eq!(leave_out.out_active_groups, 0);

    let bad_op = McastSsmFilterWire::new(99, MCAST_INCLUDE, AF_INET_DARWIN, 3, grp, src_ok, 0, 0);
    write_user_slice(&proc, va + 0x180, &bad_op.encode());
    assert_eq!(sub.ioctl_dev_pktap(PKTAP_IOC_SSM_GROUP, va + 0x180, &proc), Err(Errno::Einval));
}

#[test]
fn test_m157_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = PktapMcastSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "ssm_groups=0 pktap_frames=0 pktap_bytes=0 mcast_reports=0 ssm_allowed=0 ssm_drops=0"
    );

    sub.capture_pktap_frame_raw(15790, 15790, 1, 2, PKTAP_DIR_IN, 0, 400).unwrap();
    sub.capture_pktap_frame_raw(15790, 15791, 2, 30, PKTAP_DIR_OUT, 8, 600).unwrap();

    let grp1 = [232, 9, 9, 1, 0, 0, 0, 0];
    let grp2 = [0xFF, 0x3E, 0, 0, 0, 0, 0, 9];
    let src1 = [192, 0, 2, 91, 0, 0, 0, 0];
    let src2 = [192, 0, 2, 92, 0, 0, 0, 0];
    sub.update_ssm_group_filter_raw(15790, 1, AF_INET_DARWIN, MCAST_INCLUDE, grp1, src1).unwrap();
    sub.update_ssm_group_filter_raw(15790, 2, AF_INET6_DARWIN, MCAST_EXCLUDE, grp2, src1).unwrap();
    assert!(sub.evaluate_ssm_delivery_raw(1, grp1, src1));
    assert!(!sub.evaluate_ssm_delivery_raw(1, grp1, src2));
    sub.leave_ssm_group_raw(15790, 2, grp2).unwrap();

    let expected =
        "ssm_groups=1 pktap_frames=2 pktap_bytes=1000 mcast_reports=3 ssm_allowed=1 ssm_drops=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let expected_line = format!("{expected}\n");
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = [0u8; 160];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 15];
    assert_eq!(sub.read_at(11, &mut slice_buf), Ok(15));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[11..26]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));
}
