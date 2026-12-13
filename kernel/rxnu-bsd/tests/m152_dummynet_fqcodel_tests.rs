//! Stage M152 (`v29.2.0`, Phase XXXI) — External Host Integration Tests for Darwin `IFCQ`
//! 10-Class `FQ-CoDel` (RFC 8290 Fair-Queue Controlled Delay AQM & RFC 3168 `ECN` `CE` `0b11`
//! In-Place Congestion Marking), `dummynet` (`/dev/dummynet` Token-Bucket Bandwidth/Delay Shaper
//! Pipe), `DummynetPipeWire` (`24B`) & `FqCodelPacketWire` (`32B`) Codecs, and `sysctl [1, 233]`
//! (`kern.dummynet_fqcodel_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::dummynet_fqcodel::*;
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

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m152_01_dummynet_fqcodel_constants_and_ifcq_service_classes() {
    assert_eq!(DEV_DUMMYNET_PATH, "/dev/dummynet");
    assert_eq!(KERN_DUMMYNET_FQCODEL_SUMMARY_OID, 233);
    assert_eq!(IFCQ_SC_MAX_CLASSES, 10);
    assert_eq!(
        (
            IFCQ_SC_BK_SYS,
            IFCQ_SC_BK,
            IFCQ_SC_BE,
            IFCQ_SC_RD,
            IFCQ_SC_OAM,
            IFCQ_SC_AV,
            IFCQ_SC_RV,
            IFCQ_SC_VI,
            IFCQ_SC_VO,
            IFCQ_SC_CTL,
        ),
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
    );
    assert_eq!(FQCODEL_FLOW_BUCKETS, 16);
    assert_eq!(FQCODEL_TARGET_SOJOURN_NS, 5_000_000);
    assert_eq!(FQCODEL_DROP_SOJOURN_NS, 100_000_000);
    assert_eq!(
        (IP_ECN_MASK, IP_ECN_NOT_ECT, IP_ECN_ECT1, IP_ECN_ECT0, IP_ECN_CE),
        (0b11, 0b00, 0b01, 0b10, 0b11)
    );
    assert_eq!(
        (FQCODEL_ACTION_PASS, FQCODEL_ACTION_ECN_CE_MARKED, FQCODEL_ACTION_AQM_DROPPED),
        (1, 2, 3)
    );
    assert_eq!((DNET_PIPE_OP_CFG, DNET_PIPE_OP_DEL), (1, 2));
    assert_eq!((DNET_PIPE_WIRE_LEN, FQCODEL_PACKET_WIRE_LEN), (24, 32));
    assert_eq!(DNET_IOC_CFG_PIPE, 0xC018_4401);
    assert_eq!(DNET_IOC_ENQ_DEQ_FQCODEL, 0xC020_4402);
}

#[test]
fn test_m152_02_dummynet_pipe_24b_and_fqcodel_packet_32b_wire_codecs() {
    assert_eq!(
        (DummynetPipeWire::SIZE, core::mem::size_of::<DummynetPipeWire>()),
        (24, 24)
    );
    assert_eq!(
        (FqCodelPacketWire::SIZE, core::mem::size_of::<FqCodelPacketWire>()),
        (32, 32)
    );

    let pipe = DummynetPipeWire::new(DNET_PIPE_OP_CFG, 10, 100_000, 25, 64, 2);
    let pipe_raw = pipe.encode();
    assert_eq!(pipe_raw.len(), 24);
    assert_eq!(&pipe_raw[0..4], &DNET_PIPE_OP_CFG.to_le_bytes());
    assert_eq!(&pipe_raw[4..8], &10u32.to_le_bytes());
    assert_eq!(&pipe_raw[8..12], &100_000u32.to_le_bytes());
    assert_eq!(&pipe_raw[12..16], &25u32.to_le_bytes());
    assert_eq!(&pipe_raw[16..20], &64u32.to_le_bytes());
    assert_eq!(&pipe_raw[20..24], &2u32.to_le_bytes());
    assert_eq!(DummynetPipeWire::decode(&pipe_raw), Some(pipe));
    assert_eq!(
        DummynetPipeWire::decode(&DummynetPipeWire::default().encode()),
        Some(DummynetPipeWire::default())
    );
    assert_eq!(DummynetPipeWire::decode(&pipe_raw[..23]), None);
    assert_eq!(DummynetPipeWire::decode(&[]), None);

    let pkt = FqCodelPacketWire::new(
        0x1234_567B,
        IFCQ_SC_VO,
        IP_ECN_ECT0,
        FQCODEL_ACTION_ECN_CE_MARKED,
        0x5A,
        1400,
        0xA5A5,
        15_000_000,
        u64::from(IP_ECN_CE),
    );
    let pkt_raw = pkt.encode();
    assert_eq!(pkt_raw.len(), 32);
    assert_eq!(&pkt_raw[0..4], &0x1234_567Bu32.to_le_bytes());
    assert_eq!(
        (pkt_raw[4], pkt_raw[5], pkt_raw[6], pkt_raw[7]),
        (IFCQ_SC_VO, IP_ECN_ECT0, FQCODEL_ACTION_ECN_CE_MARKED, 0x5A)
    );
    assert_eq!(&pkt_raw[8..12], &1400u32.to_le_bytes());
    assert_eq!(&pkt_raw[16..24], &15_000_000u64.to_le_bytes());
    assert_eq!(&pkt_raw[24..32], &u64::from(IP_ECN_CE).to_le_bytes());
    assert_eq!(FqCodelPacketWire::decode(&pkt_raw), Some(pkt));
    assert_eq!(
        FqCodelPacketWire::decode(&FqCodelPacketWire::default().encode()),
        Some(FqCodelPacketWire::default())
    );
    assert_eq!(FqCodelPacketWire::decode(&pkt_raw[..31]), None);
    assert_eq!(FqCodelPacketWire::decode(&[]), None);
}

#[test]
fn test_m152_03_configure_and_delete_dummynet_pipe_raw_eperm_root_gate_and_validation() {
    let sub = DummynetFqCodelSubsystem::new();

    assert_eq!(
        sub.configure_dummynet_pipe_raw(NON_ROOT_EUID, 1, 50_000, 10, 64),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.configure_dummynet_pipe_raw(0, 0, 50_000, 10, 64), Err(Errno::Einval));
    assert_eq!(sub.configure_dummynet_pipe_raw(0, 1, 0, 10, 64), Err(Errno::Einval));
    assert_eq!(sub.configure_dummynet_pipe_raw(0, 1, 50_000, 10, 0), Err(Errno::Einval));
    assert_eq!(sub.active_pipes_count(), 0);

    assert_eq!(sub.configure_dummynet_pipe_raw(0, 1, 50_000, 10, 128), Ok(1));
    assert_eq!(sub.configure_dummynet_pipe_raw(0, 2, 10_000, 0, 32), Ok(2));
    // Updating an existing pipe ID updates parameters in-place without inflating `active_pipes_count()`.
    assert_eq!(sub.configure_dummynet_pipe_raw(0, 1, 80_000, 15, 256), Ok(2));
    assert_eq!(
        sub.lookup_dummynet_pipe_raw(1),
        Some(DummynetPipeConfig {
            bw_kbps: 80_000,
            delay_ms: 15,
            queue_limit_pkts: 256,
        })
    );
    assert_eq!(sub.lookup_dummynet_pipe_raw(99), None);

    assert_eq!(sub.delete_dummynet_pipe_raw(NON_ROOT_EUID, 1), Err(Errno::Eperm));
    assert_eq!(sub.delete_dummynet_pipe_raw(0, 99), Err(Errno::Enoent));
    assert_eq!(sub.delete_dummynet_pipe_raw(0, 1), Ok(()));
    assert_eq!(sub.delete_dummynet_pipe_raw(0, 1), Err(Errno::Enoent));
    assert_eq!(sub.lookup_dummynet_pipe_raw(1), None);
    assert_eq!(sub.active_pipes_count(), 1);
}

#[test]
fn test_m152_04_evaluate_fqcodel_sojourn_raw_low_delay_pass_and_validation() {
    let sub = DummynetFqCodelSubsystem::new();

    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x11, 10, 1200, IP_ECN_NOT_ECT, 1_000_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x11, IFCQ_SC_BE, 0, IP_ECN_NOT_ECT, 1_000_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x11, IFCQ_SC_BE, 1200, 0b100, 1_000_000),
        Err(Errno::Einval)
    );
    assert_eq!(sub.class_queue_stats_raw(10), None);
    assert_eq!(sub.packets_passed_count(), 0);

    // Sojourn `<= 5ms` (`FQCODEL_TARGET_SOJOURN_NS = 5_000_000 ns`) passes unmodified for every ECN state.
    for (ecn, sojourn_ns) in [
        (IP_ECN_NOT_ECT, 0u64),
        (IP_ECN_ECT1, 2_500_000u64),
        (IP_ECN_ECT0, FQCODEL_TARGET_SOJOURN_NS),
    ] {
        assert_eq!(
            sub.evaluate_fqcodel_sojourn_raw(0x42, IFCQ_SC_BE, 500, ecn, sojourn_ns),
            Ok((FQCODEL_ACTION_PASS, ecn))
        );
    }
    assert_eq!(
        (
            sub.packets_passed_count(),
            sub.ecn_ce_marks_count(),
            sub.aqm_drops_count(),
            sub.passed_bytes_count(),
        ),
        (3, 0, 0, 1500)
    );
}

#[test]
fn test_m152_05_evaluate_fqcodel_sojourn_raw_15ms_ect0_ect1_in_place_ecn_ce_marking() {
    let sub = DummynetFqCodelSubsystem::new();
    let sojourn_15ms = 15_000_000u64;

    // `15ms` (`> 5ms` target, `< 100ms` drop floor) marks `ECT(0)` and `ECT(1)` in-place to `IP_ECN_CE` (`0b11`).
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x1001, IFCQ_SC_VI, 1200, IP_ECN_ECT0, sojourn_15ms),
        Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x1002, IFCQ_SC_VO, 600, IP_ECN_ECT1, sojourn_15ms),
        Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x1003, IFCQ_SC_RD, 400, IP_ECN_CE, sojourn_15ms),
        Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
    );

    assert_eq!(sub.ecn_ce_marks_count(), 3);
    assert_eq!(sub.packets_passed_count(), 3);
    assert_eq!(sub.aqm_drops_count(), 0);
    assert_eq!(sub.passed_bytes_count(), 2200);
}

#[test]
fn test_m152_06_evaluate_fqcodel_sojourn_raw_25ms_not_ect_and_100ms_extreme_ect0_aqm_drops() {
    let sub = DummynetFqCodelSubsystem::new();

    // `25ms` (`> 5ms` target) on `IP_ECN_NOT_ECT` cannot be ECN-marked and is dropped by AQM.
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x2001, IFCQ_SC_BK, 1500, IP_ECN_NOT_ECT, 25_000_000),
        Ok((FQCODEL_ACTION_AQM_DROPPED, IP_ECN_NOT_ECT))
    );
    assert_eq!(sub.aqm_drops_count(), 1);

    // Extreme sojourn `>= 100ms` (`FQCODEL_DROP_SOJOURN_NS`) force-drops even ECN-capable `ECT0` / `ECT1` flows.
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(
            0x2002,
            IFCQ_SC_BE,
            1500,
            IP_ECN_ECT0,
            FQCODEL_DROP_SOJOURN_NS,
        ),
        Ok((FQCODEL_ACTION_AQM_DROPPED, IP_ECN_ECT0))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x2003, IFCQ_SC_AV, 1500, IP_ECN_ECT1, 140_000_000),
        Ok((FQCODEL_ACTION_AQM_DROPPED, IP_ECN_ECT1))
    );

    assert_eq!(sub.aqm_drops_count(), 3);
    assert_eq!(sub.ecn_ce_marks_count(), 0);
    assert_eq!(sub.packets_passed_count(), 0);
    assert_eq!(sub.passed_bytes_count(), 0);
}

#[test]
fn test_m152_07_ifcq_10_service_classes_and_16_flow_bucket_isolation() {
    let sub = DummynetFqCodelSubsystem::new();

    for sc in 0..(IFCQ_SC_MAX_CLASSES as u8) {
        let flow_hash = 0x9E37_79B0u32 | u32::from(sc + 3);
        let expected_bucket = (flow_hash as usize & (FQCODEL_FLOW_BUCKETS - 1)) as u8;
        let pkt_bytes = 200 + u32::from(sc) * 10;
        assert_eq!(
            sub.evaluate_fqcodel_sojourn_raw(flow_hash, sc, pkt_bytes, IP_ECN_ECT0, 2_000_000),
            Ok((FQCODEL_ACTION_PASS, IP_ECN_ECT0))
        );
        let stats = sub.class_queue_stats_raw(sc).unwrap();
        assert_eq!(
            stats,
            IfcqClassQueueStats {
                passed_pkts: 1,
                passed_bytes: u64::from(pkt_bytes),
                ecn_ce_marks: 0,
                aqm_drops: 0,
                last_flow_hash: flow_hash,
                active_bucket: expected_bucket,
            }
        );
    }
    assert_eq!(sub.packets_passed_count(), 10);
}

#[test]
fn test_m152_08_ioctl_dev_dummynet_pipe_lifecycle_and_fqcodel_packet_dispatch() {
    let sub = DummynetFqCodelSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(15280, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(15281, 0, Arc::clone(&vfs), false);
    let user_va = map_user_rw(&user_proc, 0x4400_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x4400_0000, 4096);

    for cmd in [DNET_IOC_CFG_PIPE, DNET_IOC_ENQ_DEQ_FQCODEL] {
        assert_eq!(sub.ioctl_dev_dummynet(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_dummynet(0xDEAD_BEEF, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(
        sub.ioctl_dev_dummynet(DNET_IOC_CFG_PIPE, 0xDEAD_0000, &root_proc),
        Err(Errno::Efault)
    );

    let cfg_pipe = DummynetPipeWire::new(DNET_PIPE_OP_CFG, 7, 25_000, 20, 100, 0);
    write_user_slice(&user_proc, user_va, &cfg_pipe.encode());
    assert_eq!(sub.ioctl_dev_dummynet(DNET_IOC_CFG_PIPE, user_va, &user_proc), Err(Errno::Eperm));

    write_user_slice(
        &root_proc,
        root_va,
        &DummynetPipeWire::new(99, 7, 25_000, 20, 100, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_dummynet(DNET_IOC_CFG_PIPE, root_va, &root_proc), Err(Errno::Einval));

    write_user_slice(&root_proc, root_va, &cfg_pipe.encode());
    assert_eq!(sub.ioctl_dev_dummynet(DNET_IOC_CFG_PIPE, root_va, &root_proc), Ok(0));
    let cfg_out = DummynetPipeWire::decode(&read_user_vec(&root_proc, root_va, 24)).unwrap();
    assert_eq!(cfg_out.out_active_pipes, 1);

    let cases = [
        (IP_ECN_ECT0, 3_000_000u64, FQCODEL_ACTION_PASS, IP_ECN_ECT0),
        (IP_ECN_ECT0, 15_000_000u64, FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE),
        (IP_ECN_NOT_ECT, 25_000_000u64, FQCODEL_ACTION_AQM_DROPPED, IP_ECN_NOT_ECT),
        (IP_ECN_ECT0, 120_000_000u64, FQCODEL_ACTION_AQM_DROPPED, IP_ECN_ECT0),
    ];
    for (idx, (in_ecn, sojourn_ns, exp_action, exp_ecn)) in cases.into_iter().enumerate() {
        let off = user_va + 0x40 + (idx as u64) * 0x40;
        let req = FqCodelPacketWire::new(0x7700 + idx as u32, IFCQ_SC_VO, in_ecn, 0, 0, 1000, 0, sojourn_ns, 0);
        write_user_slice(&user_proc, off, &req.encode());
        assert_eq!(sub.ioctl_dev_dummynet(DNET_IOC_ENQ_DEQ_FQCODEL, off, &user_proc), Ok(0));
        let out = FqCodelPacketWire::decode(&read_user_vec(&user_proc, off, 32)).unwrap();
        assert_eq!((out.out_action, out.out_ecn_bits), (exp_action, u64::from(exp_ecn)));
    }

    let del_pipe = DummynetPipeWire::new(DNET_PIPE_OP_DEL, 7, 0, 0, 0, 99);
    write_user_slice(&root_proc, root_va, &del_pipe.encode());
    assert_eq!(sub.ioctl_dev_dummynet(DNET_IOC_CFG_PIPE, root_va, &root_proc), Ok(0));
    let del_out = DummynetPipeWire::decode(&read_user_vec(&root_proc, root_va, 24)).unwrap();
    assert_eq!(del_out.out_active_pipes, 0);
}

#[test]
fn test_m152_09_on_process_exit_and_format_summary_exact_output() {
    let sub = DummynetFqCodelSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_pipes=0 passed_pkts=0 ecn_ce_marks=0 aqm_drops=0 passed_bytes=0"
    );

    sub.configure_dummynet_pipe_raw(0, 1, 100_000, 5, 128).unwrap();
    sub.configure_dummynet_pipe_raw(0, 2, 50_000, 10, 64).unwrap();
    sub.delete_dummynet_pipe_raw(0, 2).unwrap();

    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x101, IFCQ_SC_CTL, 500, IP_ECN_NOT_ECT, 2_000_000),
        Ok((FQCODEL_ACTION_PASS, IP_ECN_NOT_ECT))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x102, IFCQ_SC_VO, 1000, IP_ECN_ECT0, 15_000_000),
        Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x103, IFCQ_SC_BK, 800, IP_ECN_NOT_ECT, 25_000_000),
        Ok((FQCODEL_ACTION_AQM_DROPPED, IP_ECN_NOT_ECT))
    );
    assert_eq!(
        sub.evaluate_fqcodel_sojourn_raw(0x104, IFCQ_SC_BE, 800, IP_ECN_ECT0, 100_000_000),
        Ok((FQCODEL_ACTION_AQM_DROPPED, IP_ECN_ECT0))
    );

    sub.on_process_exit(15290);

    let expected = "active_pipes=1 passed_pkts=2 ecn_ce_marks=1 aqm_drops=2 passed_bytes=1500";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
