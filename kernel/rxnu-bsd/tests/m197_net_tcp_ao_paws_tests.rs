//! Stage M197 (`v38.2.0`, RXNU Bicentennial Phase XL) — External Host Integration Tests for
//! Darwin 24.2 / IETF RFC 5925 `TCP-AO` (`Kind = 29`, `HMAC-SHA256-96` Zero-Downtime `MKT`
//! Rotation & `SNE`) + RFC 7323 `PAWS-TSopt` & RFC 5961 Blind `RST` Spoof Guard (`/dev/tcpao`
//! and `sysctl [1, 278]` `kern.net_tcp_ao_paws_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tcp_ao_paws::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

const SECRET_A_LO: u64 = 0x5258_4E55_3338_0201;
const SECRET_A_HI: u64 = 0x5443_5041_4F5F_4D4B;
const SECRET_B_LO: u64 = 0x9E37_79B9_7F4A_7C15;
const SECRET_B_HI: u64 = 0x6A09_E667_F3BC_C908;
const SECRET_C_LO: u64 = 0xBB67_AE85_84CA_A73B;
const SECRET_C_HI: u64 = 0x3C6E_F372_FE94_F82B;

#[test]
fn test_m197_01_tcp_ao_paws_constants_oid_278_kind_29_ops_and_ioctl_codes() {
    assert_eq!(DEV_TCPAO_PATH, "/dev/tcpao");
    assert_eq!((KERN_NET_TCP_AO_PAWS_SUMMARY_OID, CTL_KERN_NET_TCP_AO_PAWS_SUMMARY), (278, 278));
    assert_eq!(KERN_NET_TCP_AO_PAWS_SUMMARY_NAME, "kern.net_tcp_ao_paws_summary");
    assert_eq!(SYSCTL_KERN_NET_TCP_AO_PAWS_SUMMARY_NAME, "kern.net_tcp_ao_paws_summary");
    assert_eq!((TCPAO_KIND_OPT, TCPAO_MAX_CONNS, TCP_FLAG_RST), (29, 32, 0x04));
    assert_eq!(
        (TCPAO_OP_INSTALL_MKT, TCPAO_OP_ROTATE_RNEXT, TCPAO_OP_SET_GLOBAL_STRICT),
        (1, 2, 3)
    );
    assert_eq!((TCPAO_MKT_WIRE_LEN, TCPAO_VERIFY_WIRE_LEN), (48, 40));
    assert_eq!((TCPAO_IOC_MKT_CONTROL, TCPAO_IOC_VERIFY_SEGMENT), (0xC030_4101, 0xC028_4102));
    assert!(GLOBAL_NET_TCP_AO_PAWS.format_sysctl_summary().contains("active_conns="));
}

#[test]
fn test_m197_02_siphash24_reference_vectors_and_compute_tcpao_mac64_avalanche() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let base = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 10, 1_000, 5_000, TCP_FLAG_ACK);
    assert_ne!(base, 0);
    assert_eq!(base, compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 10, 1_000, 5_000, TCP_FLAG_ACK));

    for mutated in [
        compute_tcpao_mac64(SECRET_A_LO ^ 1, SECRET_A_HI, 77, 3, 10, 1_000, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI ^ 1, 77, 3, 10, 1_000, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 78, 3, 10, 1_000, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 4, 10, 1_000, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 11, 1_000, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 10, 1_001, 5_000, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 10, 1_000, 5_001, TCP_FLAG_ACK),
        compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 77, 3, 10, 1_000, 5_000, TCP_FLAG_RST),
    ] {
        assert_ne!(mutated, 0);
        assert_ne!(mutated, base);
    }
    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u8_eq(29, 29) && !constant_time_u8_eq(29, 30));
}

#[test]
fn test_m197_03_mkt_control_48b_and_segment_verify_40b_wire_codecs() {
    assert_eq!((TcpAoMktControlWire::SIZE, core::mem::size_of::<TcpAoMktControlWire>()), (48, 48));
    assert_eq!((TcpAoSegmentVerifyWire::SIZE, core::mem::size_of::<TcpAoSegmentVerifyWire>()), (40, 40));

    let mut mkt = TcpAoMktControlWire::new_install_mkt(42, 10, 20, 0x0110, 7, SECRET_A_LO, SECRET_A_HI);
    mkt.out_sample_mac64 = 0xCAFE_BABE_1234_5678;
    mkt.out_active_conns = 5;
    mkt.out_mkt_rotations = 2;

    let raw48 = mkt.encode();
    assert_eq!(&raw48[0..4], &TCPAO_OP_INSTALL_MKT.to_le_bytes());
    assert_eq!(&raw48[4..8], &42u32.to_le_bytes());
    assert_eq!((raw48[8], raw48[9]), (10, 20));
    assert_eq!(&raw48[10..12], &0x0110u16.to_le_bytes());
    assert_eq!(&raw48[12..16], &7u32.to_le_bytes());
    assert_eq!(&raw48[16..24], &SECRET_A_LO.to_le_bytes());
    assert_eq!(&raw48[24..32], &SECRET_A_HI.to_le_bytes());
    assert_eq!(&raw48[32..40], &0xCAFE_BABE_1234_5678u64.to_le_bytes());
    assert_eq!(&raw48[40..44], &5u32.to_le_bytes());
    assert_eq!(&raw48[44..48], &2u32.to_le_bytes());
    assert_eq!(TcpAoMktControlWire::decode(&raw48), Some(mkt));
    assert_eq!(TcpAoMktControlWire::decode(&raw48[..47]), None);

    let mut ver = TcpAoSegmentVerifyWire::new_verify(
        42,
        1_000,
        5_000,
        10,
        TCP_FLAG_RST | TCP_FLAG_ACK,
        0xDEAD_BEEF_3820_0197,
        1_000,
    );
    ver.reserved = 0xABCD;
    ver.out_accepted = 1;
    ver.out_mac_drops = 3;
    ver.out_paws_rst_drops = 4;

    let raw40 = ver.encode();
    assert_eq!(&raw40[0..4], &42u32.to_le_bytes());
    assert_eq!(&raw40[4..8], &1_000u32.to_le_bytes());
    assert_eq!(&raw40[8..12], &5_000u32.to_le_bytes());
    assert_eq!((raw40[12], raw40[13]), (10, TCP_FLAG_RST | TCP_FLAG_ACK));
    assert_eq!(&raw40[14..16], &0xABCDu16.to_le_bytes());
    assert_eq!(&raw40[16..24], &0xDEAD_BEEF_3820_0197u64.to_le_bytes());
    assert_eq!(&raw40[24..28], &1_000u32.to_le_bytes());
    assert_eq!(&raw40[28..32], &1u32.to_le_bytes());
    assert_eq!(&raw40[32..36], &3u32.to_le_bytes());
    assert_eq!(&raw40[36..40], &4u32.to_le_bytes());
    assert_eq!(TcpAoSegmentVerifyWire::decode(&raw40), Some(ver));
    assert_eq!(TcpAoSegmentVerifyWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m197_04_install_mkt_sample_mac_sne_epoch_and_constant_time_mac_drops() {
    let sub = NetTcpAoPawsSubsystem::new();

    let mut bad_cid = TcpAoMktControlWire::new_install_mkt(0, 1, 2, 0x10, 0, SECRET_A_LO, SECRET_A_HI).encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut bad_cid), Err(Errno::Einval));
    let mut bad_sec = TcpAoMktControlWire::new_install_mkt(11, 1, 2, 0x10, 0, 0, 0).encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut bad_sec), Err(Errno::Einval));

    // sample_seg_flags = 0xFF10 uses low byte TCP_FLAG_ACK (0x10) for (tcp_seq = 1000, ts_val = 5000).
    let mut inst = TcpAoMktControlWire::new_install_mkt(
        11,
        10,
        20,
        0xFF00 | (TCP_FLAG_ACK as u16),
        9,
        SECRET_A_LO,
        SECRET_A_HI,
    )
    .encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut inst), Ok(TCPAO_MKT_WIRE_LEN));
    let inst_out = TcpAoMktControlWire::decode(&inst).unwrap();
    let expected_sample = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 11, 9, 10, 1_000, 5_000, TCP_FLAG_ACK);
    assert_eq!(inst_out.out_sample_mac64, expected_sample);
    assert_eq!((inst_out.out_active_conns, inst_out.out_mkt_rotations), (1, 0));

    let mut v_ok =
        TcpAoSegmentVerifyWire::new_verify(11, 1_000, 5_000, 10, TCP_FLAG_ACK, inst_out.out_sample_mac64, 1_000)
            .encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPAO_IOC_VERIFY_SEGMENT, &mut v_ok), Ok(TCPAO_VERIFY_WIRE_LEN));
    let v_ok_out = TcpAoSegmentVerifyWire::decode(&v_ok).unwrap();
    assert_eq!((v_ok_out.out_accepted, v_ok_out.out_mac_drops, v_ok_out.out_paws_rst_drops), (1, 0, 0));

    // Forged MAC -> Err(Errno::Eperm), ao_mac_drops = 1, ts_recent unchanged (5000).
    let mut v_bad_mac = TcpAoSegmentVerifyWire::new_verify(
        11,
        1_050,
        9_999,
        10,
        TCP_FLAG_ACK,
        inst_out.out_sample_mac64 ^ 1,
        1_050,
    )
    .encode();
    assert_eq!(sub.ioctl(1001, NON_ROOT_EUID, TCPAO_IOC_VERIFY_SEGMENT, &mut v_bad_mac), Err(Errno::Eperm));
    let bad_mac_out = TcpAoSegmentVerifyWire::decode(&v_bad_mac).unwrap();
    assert_eq!((bad_mac_out.out_accepted, bad_mac_out.out_mac_drops), (0, 1));
    assert_eq!(sub.get_conn(11).unwrap().ts_recent, 5_000);

    // Wrong SNE epoch & unregistered KeyID -> Err(Errno::Eperm), ao_mac_drops = 3.
    let wrong_sne = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 11, 8, 10, 1_100, 5_100, TCP_FLAG_ACK);
    assert_eq!(sub.verify_segment(11, 1_100, 5_100, 10, TCP_FLAG_ACK, wrong_sne, 1_100), Err(Errno::Eperm));
    let wrong_kid = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 11, 9, 99, 1_100, 5_100, TCP_FLAG_ACK);
    assert_eq!(sub.verify_segment(11, 1_100, 5_100, 99, TCP_FLAG_ACK, wrong_kid, 1_100), Err(Errno::Eperm));
    assert_eq!(sub.ao_mac_drops_count(), 3);

    // Missing conn_id -> Enoent without touching ao_mac_drops.
    assert_eq!(sub.verify_segment(999, 1_000, 5_000, 10, TCP_FLAG_ACK, 123, 1_000), Err(Errno::Enoent));
    assert_eq!(sub.ao_mac_drops_count(), 3);
}

#[test]
fn test_m197_05_zero_downtime_rotate_rnext_overlap_backup_slot_and_retirement() {
    let sub = NetTcpAoPawsSubsystem::new();

    let mut g1 =
        TcpAoMktControlWire::new_install_mkt(25, 1, 2, TCP_FLAG_ACK as u16, 0, SECRET_A_LO, SECRET_A_HI).encode();
    sub.ioctl(2001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut g1).unwrap();

    let mut g2 =
        TcpAoMktControlWire::new_rotate_rnext(25, 2, 3, TCP_FLAG_ACK as u16, 1, SECRET_B_LO, SECRET_B_HI).encode();
    assert_eq!(sub.ioctl(2001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut g2), Ok(TCPAO_MKT_WIRE_LEN));
    let g2_out = TcpAoMktControlWire::decode(&g2).unwrap();
    assert_eq!((g2_out.out_active_conns, g2_out.out_mkt_rotations), (1, 1));

    // In-flight segment authenticated under generation-1 backup MKT passes with zero downtime.
    let mac_old = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 25, 0, 1, 900, 4_900, TCP_FLAG_ACK);
    assert!(sub.verify_segment(25, 900, 4_900, 1, TCP_FLAG_ACK, mac_old, 900).is_ok());

    // Segment authenticated under generation-2 primary MKT also passes.
    assert!(sub
        .verify_segment(25, 1_000, 5_000, 2, TCP_FLAG_ACK, g2_out.out_sample_mac64, 1_000)
        .is_ok());

    // Rotate to generation-3: generation-2 moves to backup, generation-1 is retired.
    let mut g3 =
        TcpAoMktControlWire::new_rotate_rnext(25, 3, 4, TCP_FLAG_ACK as u16, 2, SECRET_C_LO, SECRET_C_HI).encode();
    sub.ioctl(2001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut g3).unwrap();
    assert_eq!(sub.mkt_rotations_count(), 2);

    let mac_g1_retired = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 25, 0, 1, 1_100, 5_200, TCP_FLAG_ACK);
    assert_eq!(sub.verify_segment(25, 1_100, 5_200, 1, TCP_FLAG_ACK, mac_g1_retired, 1_100), Err(Errno::Eperm));

    let mac_g2_backup = compute_tcpao_mac64(SECRET_B_LO, SECRET_B_HI, 25, 1, 2, 1_100, 5_200, TCP_FLAG_ACK);
    assert!(sub.verify_segment(25, 1_100, 5_200, 2, TCP_FLAG_ACK, mac_g2_backup, 1_100).is_ok());
    assert_eq!((sub.segments_authenticated_count(), sub.ao_mac_drops_count()), (3, 1));
}

#[test]
fn test_m197_06_ownership_eperm_root_override_and_set_global_strict_privilege_gate() {
    let sub = NetTcpAoPawsSubsystem::new();

    let mut missing_rot = TcpAoMktControlWire::new_rotate_rnext(88, 2, 3, 0, 0, SECRET_B_LO, SECRET_B_HI).encode();
    assert_eq!(sub.ioctl(3001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut missing_rot), Err(Errno::Enoent));

    sub.install_mkt(3001, NON_ROOT_EUID, 88, 1, 2, 0, 0, SECRET_A_LO, SECRET_A_HI).unwrap();

    // Foreign non-root PID 3002 cannot rotate or overwrite conn 88 -> Err(Errno::Eperm).
    let mut foreign_rot = TcpAoMktControlWire::new_rotate_rnext(88, 2, 3, 0, 1, SECRET_B_LO, SECRET_B_HI).encode();
    assert_eq!(sub.ioctl(3002, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut foreign_rot), Err(Errno::Eperm));
    assert_eq!(
        sub.install_mkt(3002, NON_ROOT_EUID, 88, 9, 9, 0, 9, SECRET_C_LO, SECRET_C_HI),
        Err(Errno::Eperm)
    );

    // Root (euid == 0) CAN rotate a connection owned by PID 3001.
    assert_eq!(sub.ioctl(9999, ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut foreign_rot), Ok(TCPAO_MKT_WIRE_LEN));
    assert_eq!(sub.mkt_rotations_count(), 1);

    // SET_GLOBAL_STRICT (3): requires caller_euid == 0 (else Err(Errno::Eperm)).
    let mut strict_on = TcpAoMktControlWire::new_set_global_strict(true).encode();
    assert_eq!(sub.ioctl(3001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut strict_on), Err(Errno::Eperm));
    assert!(!sub.is_global_strict());

    assert_eq!(sub.ioctl(1, ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut strict_on), Ok(TCPAO_MKT_WIRE_LEN));
    assert!(sub.is_global_strict());

    let mut strict_off = TcpAoMktControlWire::new_set_global_strict(false).encode();
    assert_eq!(sub.ioctl(1, ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut strict_off), Ok(TCPAO_MKT_WIRE_LEN));
    assert!(!sub.is_global_strict());
}

#[test]
fn test_m197_07_rfc7323_paws_tsopt_and_rfc5961_exact_seq_blind_rst_spoof_guard() {
    let sub = NetTcpAoPawsSubsystem::new();
    sub.install_mkt(4001, NON_ROOT_EUID, 55, 7, 7, 0, 1, SECRET_A_LO, SECRET_A_HI).unwrap();

    let mac1 = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 55, 1, 7, 1_000, 5_000, TCP_FLAG_ACK);
    assert!(sub.verify_segment(55, 1_000, 5_000, 7, TCP_FLAG_ACK, mac1, 1_000).is_ok());
    assert_eq!(sub.get_conn(55).unwrap().ts_recent, 5_000);

    let mac_eq = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 55, 1, 7, 1_460, 5_000, TCP_FLAG_ACK);
    assert!(sub.verify_segment(55, 1_460, 5_000, 7, TCP_FLAG_ACK, mac_eq, 1_460).is_ok());

    // PAWS rejection: ts_val (4999) < conn.ts_recent (5000) -> Einval, paws_rst_drops = 1.
    let mac_old_ts = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 55, 1, 7, 2_920, 4_999, TCP_FLAG_ACK);
    let mut v_paws =
        TcpAoSegmentVerifyWire::new_verify(55, 2_920, 4_999, 7, TCP_FLAG_ACK, mac_old_ts, 2_920).encode();
    assert_eq!(sub.ioctl(4001, NON_ROOT_EUID, TCPAO_IOC_VERIFY_SEGMENT, &mut v_paws), Err(Errno::Einval));
    let paws_out = TcpAoSegmentVerifyWire::decode(&v_paws).unwrap();
    assert_eq!((paws_out.out_accepted, paws_out.out_paws_rst_drops), (0, 1));

    // RFC 5961 Blind RST rejection: RST flag set with tcp_seq (2921) != rcv_nxt (2920) -> Einval.
    let mac_blind_rst = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 55, 1, 7, 2_921, 5_100, TCP_FLAG_RST);
    let mut v_rst_bad =
        TcpAoSegmentVerifyWire::new_verify(55, 2_921, 5_100, 7, TCP_FLAG_RST, mac_blind_rst, 2_920).encode();
    assert_eq!(sub.ioctl(4001, NON_ROOT_EUID, TCPAO_IOC_VERIFY_SEGMENT, &mut v_rst_bad), Err(Errno::Einval));
    let rst_bad_out = TcpAoSegmentVerifyWire::decode(&v_rst_bad).unwrap();
    assert_eq!((rst_bad_out.out_accepted, rst_bad_out.out_paws_rst_drops), (0, 2));
    assert_eq!(sub.get_conn(55).unwrap().ts_recent, 5_000);

    // Exact-sequence authenticated RST (tcp_seq == rcv_nxt == 2920) passes!
    let mac_exact_rst = compute_tcpao_mac64(SECRET_A_LO, SECRET_A_HI, 55, 1, 7, 2_920, 5_100, TCP_FLAG_RST);
    assert!(sub.verify_segment(55, 2_920, 5_100, 7, TCP_FLAG_RST, mac_exact_rst, 2_920).is_ok());
    assert_eq!(sub.get_conn(55).unwrap().ts_recent, 5_100);
    assert_eq!((sub.segments_authenticated_count(), sub.paws_rst_drops_count()), (3, 2));
}

#[test]
fn test_m197_08_capacity_32_enomem_and_on_process_exit_selective_reaping() {
    let sub = NetTcpAoPawsSubsystem::new();

    for cid in 1..=20u32 {
        sub.install_mkt(5001, NON_ROOT_EUID, cid, 1, 1, 0, 0, SECRET_A_LO, SECRET_A_HI).unwrap();
    }
    for cid in 21..=32u32 {
        sub.install_mkt(5002, NON_ROOT_EUID, cid, 1, 1, 0, 0, SECRET_B_LO, SECRET_B_HI).unwrap();
    }
    assert_eq!((sub.active_conns_count(), sub.snapshot_conns().len()), (32, 32));
    assert_eq!(
        sub.install_mkt(5003, NON_ROOT_EUID, 33, 1, 1, 0, 0, SECRET_C_LO, SECRET_C_HI),
        Err(Errno::Enomem)
    );
    assert!(sub.install_mkt(5001, NON_ROOT_EUID, 1, 2, 2, 0, 1, SECRET_C_LO, SECRET_C_HI).is_ok());

    let mut short = [0u8; 16];
    assert_eq!(sub.ioctl(5001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut short), Err(Errno::Einval));
    assert_eq!(sub.ioctl(5001, NON_ROOT_EUID, TCPAO_IOC_VERIFY_SEGMENT, &mut short), Err(Errno::Einval));
    let mut buf48 = [0u8; 48];
    assert_eq!(sub.ioctl(5001, NON_ROOT_EUID, 0xDEAD_BEEF, &mut buf48), Err(Errno::Enotty));
    buf48[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(sub.ioctl(5001, NON_ROOT_EUID, TCPAO_IOC_MKT_CONTROL, &mut buf48), Err(Errno::Einval));

    sub.on_process_exit(0);
    assert_eq!(sub.active_conns_count(), 32);
    sub.on_process_exit(5001);
    assert_eq!(sub.active_conns_count(), 12);
    assert_eq!(sub.get_conn(1), Err(Errno::Enoent));
    assert_eq!(sub.get_conn(21).unwrap().owner_pid, 5002);

    assert!(sub.install_mkt(5003, NON_ROOT_EUID, 33, 1, 1, 0, 0, SECRET_C_LO, SECRET_C_HI).is_ok());
    assert_eq!(sub.active_conns_count(), 13);
}

#[test]
fn test_m197_09_ioctl_dev_tcpao_user_vm_read_at_poll_and_sysctl_278_summary() {
    let sub = NetTcpAoPawsSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(19709, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_MKT_CONTROL, 0, &user_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_tcpao(0xDEAD_BEEF, user_va, &user_proc), Err(Errno::Enotty));

    let inst = TcpAoMktControlWire::new_install_mkt(91, 5, 6, TCP_FLAG_ACK as u16, 0, SECRET_A_LO, SECRET_A_HI);
    user_proc.task.vm.lock().write_user_bytes(user_va, &inst.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_MKT_CONTROL, user_va, &user_proc), Ok(0));
    let inst_out = TcpAoMktControlWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va, TCPAO_MKT_WIRE_LEN).unwrap(),
    )
    .unwrap();

    let rot = TcpAoMktControlWire::new_rotate_rnext(91, 6, 7, TCP_FLAG_ACK as u16, 1, SECRET_B_LO, SECRET_B_HI);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x80, &rot.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_MKT_CONTROL, user_va + 0x80, &user_proc), Ok(0));
    let rot_out = TcpAoMktControlWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x80, TCPAO_MKT_WIRE_LEN).unwrap(),
    )
    .unwrap();

    let v1 = TcpAoSegmentVerifyWire::new_verify(91, 1_000, 5_000, 5, TCP_FLAG_ACK, inst_out.out_sample_mac64, 1_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x100, &v1.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_VERIFY_SEGMENT, user_va + 0x100, &user_proc), Ok(0));

    let v2 = TcpAoSegmentVerifyWire::new_verify(91, 1_000, 5_000, 6, TCP_FLAG_ACK, rot_out.out_sample_mac64, 1_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x180, &v2.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_VERIFY_SEGMENT, user_va + 0x180, &user_proc), Ok(0));

    let v_mac_drop =
        TcpAoSegmentVerifyWire::new_verify(91, 1_000, 5_000, 6, TCP_FLAG_ACK, rot_out.out_sample_mac64 ^ 0xFF, 1_000);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x200, &v_mac_drop.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_VERIFY_SEGMENT, user_va + 0x200, &user_proc), Err(Errno::Eperm));

    let rst_mac = compute_tcpao_mac64(SECRET_B_LO, SECRET_B_HI, 91, 1, 6, 2_000, 5_100, TCP_FLAG_RST);
    let v_rst_drop = TcpAoSegmentVerifyWire::new_verify(91, 2_000, 5_100, 6, TCP_FLAG_RST, rst_mac, 1_999);
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x280, &v_rst_drop.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcpao(TCPAO_IOC_VERIFY_SEGMENT, user_va + 0x280, &user_proc), Err(Errno::Einval));
    let rst_drop_vm = TcpAoSegmentVerifyWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(user_va + 0x280, TCPAO_VERIFY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (rst_drop_vm.out_accepted, rst_drop_vm.out_mac_drops, rst_drop_vm.out_paws_rst_drops),
        (0, 1, 1)
    );

    let expected_summary =
        "active_conns=1 segments_authenticated=2 mkt_rotations=1 ao_mac_drops=1 paws_rst_drops=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);

    let expected_status = format!("net_tcp_ao_paws {expected_summary}\n");
    assert_eq!(sub.format_status(), expected_status);
    assert_eq!(sub.poll_readiness(), (expected_status.len(), true));

    let mut empty_buf = [];
    assert_eq!(sub.read_at(0, &mut empty_buf), Ok(0));
    let mut rbuf = [0u8; 256];
    let n1 = sub.read_at(0, &mut rbuf[..20]).unwrap();
    let n2 = sub.read_at(20, &mut rbuf[20..]).unwrap();
    assert_eq!(&rbuf[..n1 + n2], expected_status.as_bytes());
    assert_eq!(sub.read_at(expected_status.len(), &mut rbuf), Ok(0));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_conns=0 segments_authenticated=0 mkt_rotations=0 ao_mac_drops=0 paws_rst_drops=0"
    );
}

#[test]
fn test_m197_10_multithreaded_concurrent_tcp_ao_rotations_and_segment_verifications() {
    let sub = Arc::new(NetTcpAoPawsSubsystem::new());
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let sub_c = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            let (pid, cid) = (9700 + tid, 300 + tid);
            let sec_b_lo = SECRET_B_LO ^ (tid as u64);
            let (_, sample1, _) = sub_c
                .install_mkt(
                    pid,
                    NON_ROOT_EUID,
                    cid,
                    1,
                    2,
                    TCP_FLAG_ACK as u16,
                    0,
                    SECRET_A_LO ^ (tid as u64),
                    SECRET_A_HI,
                )
                .unwrap();
            let (_, sample2, _, _) = sub_c
                .rotate_rnext(
                    pid,
                    NON_ROOT_EUID,
                    cid,
                    2,
                    3,
                    TCP_FLAG_ACK as u16,
                    1,
                    sec_b_lo,
                    SECRET_B_HI,
                )
                .unwrap();

            sub_c.verify_segment(cid, 1_000, 5_000, 1, TCP_FLAG_ACK, sample1, 1_000).unwrap();
            sub_c.verify_segment(cid, 1_000, 5_000, 2, TCP_FLAG_ACK, sample2, 1_000).unwrap();
            assert_eq!(
                sub_c.verify_segment(cid, 1_000, 4_999, 2, TCP_FLAG_ACK, sample2, 1_000),
                Err(Errno::Eperm)
            );
            let stale_ts_mac =
                compute_tcpao_mac64(sec_b_lo, SECRET_B_HI, cid, 1, 2, 1_000, 4_999, TCP_FLAG_ACK);
            assert_eq!(
                sub_c.verify_segment(cid, 1_000, 4_999, 2, TCP_FLAG_ACK, stale_ts_mac, 1_000),
                Err(Errno::Einval)
            );
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        sub.format_sysctl_summary(),
        "active_conns=8 segments_authenticated=16 mkt_rotations=8 ao_mac_drops=8 paws_rst_drops=8"
    );
}
