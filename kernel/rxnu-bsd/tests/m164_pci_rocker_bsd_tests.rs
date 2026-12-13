//! Stage M164 (`v31.4.0`, Phase XXXIII) — External Host Integration Tests for BSD `/dev/rocker0`
//! (`PciRockerSubsystem`), Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port 10GbE OpenFlow Switch
//! (`1b36:0006`, Intel VT-d Domain `33`, `IOVA = 0x4A00_0000`) Presence Attach, `RockerInfoWire`
//! (`24B`) & `RockerOfdpaProbeWire` (`8B`) Codecs, OF-DPA TLV Command Probe & Invalid `0` Command
//! `Einval` Guard, Status Snapshot Reads, `/dev/rocker0` `ioctl`s, Even-Parity `SeqLock` Telemetry,
//! and `sysctl [1, 245]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_rocker::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m164_01_pci_rocker_constants() {
    assert_eq!(DEV_ROCKER0_PATH, "/dev/rocker0");
    assert_eq!(KERN_PCI_ROCKER_SUMMARY_OID, 245);
    assert_eq!(CTL_KERN_PCI_ROCKER_SUMMARY, 245);
    assert_eq!(ROCKER_VTD_DOMAIN_ID, 33);
    assert_eq!(ROCKER_DMA_IOVA_BASE, 0x4A00_0000);
    assert_eq!((ROCKER_VENDOR_ID, ROCKER_DEVICE_ID), (0x1b36, 0x0006));
    assert_eq!(ROCKER_BOGUS_MAGIC, 0xDEAD_BABE);
    assert_eq!(
        (ROCKER_DEFAULT_SWITCH_ID, ROCKER_DEFAULT_PHYS_PORTS),
        (0x5258_4E55_0000_0033, 4)
    );
    assert_eq!(
        (
            ROCKER_CMD_INVALID,
            ROCKER_CMD_GET_PORT_SETTINGS,
            ROCKER_CMD_OF_DPA_FLOW_ADD,
            ROCKER_CMD_OF_DPA_FLOW_MOD,
            ROCKER_CMD_OF_DPA_FLOW_DEL,
            ROCKER_CMD_OF_DPA_GROUP_ADD,
        ),
        (0, 1, 7, 8, 9, 11)
    );
    assert_eq!(
        (
            ROCKER_OF_DPA_TABLE_ID_INGRESS_PORT,
            ROCKER_OF_DPA_TABLE_ID_VLAN,
            ROCKER_OF_DPA_TABLE_ID_TERMINATION_MAC,
            ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING,
            ROCKER_OF_DPA_TABLE_ID_BRIDGING,
            ROCKER_OF_DPA_TABLE_ID_ACL_POLICY,
        ),
        (0, 10, 20, 30, 50, 60)
    );
    assert_eq!(
        (ROCKER_INFO_WIRE_LEN, ROCKER_OFDPA_PROBE_WIRE_LEN),
        (24, 8)
    );
    assert_eq!(
        (ROCKER_IOC_GET_INFO, ROCKER_IOC_OFDPA_PROBE),
        (0x4018_5201, 0xC008_5202)
    );
}

#[test]
fn test_m164_02_rocker_info_24b_and_ofdpa_probe_8b_wire_codecs() {
    assert_eq!((RockerInfoWire::SIZE, ROCKER_INFO_WIRE_LEN), (24, 24));
    assert_eq!(
        (RockerOfdpaProbeWire::SIZE, ROCKER_OFDPA_PROBE_WIRE_LEN),
        (8, 8)
    );

    let info = RockerInfoWire::new(
        0x1b36,
        0x0006,
        33,
        4,
        1,
        ROCKER_BOGUS_MAGIC,
        5,
        ROCKER_DEFAULT_SWITCH_ID,
    );
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 24);
    assert_eq!(RockerInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        RockerInfoWire::decode(&RockerInfoWire::zeroed().encode()),
        Some(RockerInfoWire::default())
    );
    assert_eq!(RockerInfoWire::decode(&info_bytes[..23]), None);
    assert_eq!(RockerInfoWire::decode(&[]), None);

    let probe = RockerOfdpaProbeWire::new(
        ROCKER_CMD_OF_DPA_FLOW_ADD,
        ROCKER_OF_DPA_TABLE_ID_ACL_POLICY,
        ROCKER_BOGUS_MAGIC,
    );
    let probe_bytes = probe.encode();
    assert_eq!(probe_bytes.len(), 8);
    assert_eq!(RockerOfdpaProbeWire::decode(&probe_bytes), Some(probe));

    let req = RockerOfdpaProbeWire::new_req(
        ROCKER_CMD_OF_DPA_FLOW_ADD,
        ROCKER_OF_DPA_TABLE_ID_VLAN,
    );
    assert_eq!(
        (req.cmd_type, req.table_id, req.out_bogus_magic),
        (7, 10, 0)
    );
    assert_eq!(RockerOfdpaProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(
        RockerOfdpaProbeWire::decode(&RockerOfdpaProbeWire::zeroed().encode()),
        Some(RockerOfdpaProbeWire::default())
    );
    assert_eq!(RockerOfdpaProbeWire::decode(&probe_bytes[..7]), None);
    assert_eq!(RockerOfdpaProbeWire::decode(&[]), None);
}

#[test]
fn test_m164_03_attach_pci_presence_and_query_switch_info_raw() {
    let sub = PciRockerSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, ROCKER_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, ROCKER_BOGUS_MAGIC, ROCKER_DEFAULT_SWITCH_ID, 8, 33);
    assert!(sub.hw_attached());

    let info = sub.query_switch_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.phys_ports,
            info.hw_online,
            info.bogus_magic,
            info.cmd_probes,
            info.switch_id,
        ),
        (0x1b36, 0x0006, 33, 8, 1, 0xDEAD_BABE, 0, 0x5258_4E55_0000_0033)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero capability fields fall back to canonical QEMU Rocker defaults & VT-d Domain `33`.
    sub.attach_pci_presence(false, 0, 0, 0, 0);
    let fallback = sub.query_switch_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.phys_ports,
            fallback.bogus_magic,
            fallback.switch_id,
        ),
        (
            0,
            ROCKER_VTD_DOMAIN_ID,
            ROCKER_DEFAULT_PHYS_PORTS as u8,
            ROCKER_BOGUS_MAGIC,
            ROCKER_DEFAULT_SWITCH_ID,
        )
    );
}

#[test]
fn test_m164_04_submit_ofdpa_probe_raw_zero_cmd_einval_and_valid_tlvs() {
    let sub = PciRockerSubsystem::new();
    sub.attach_pci_presence(true, ROCKER_BOGUS_MAGIC, ROCKER_DEFAULT_SWITCH_ID, 4, 33);
    let seq_before = sub.telemetry_sequence();

    // Invalid `0` command type fails with `Einval` without mutating `SeqLock` sequence or counters.
    assert_eq!(
        sub.submit_ofdpa_probe_raw(ROCKER_CMD_INVALID),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().ofdpa_probes, 0);
    assert_eq!(sub.last_ofdpa_record(), (0, ROCKER_BOGUS_MAGIC));

    assert_eq!(
        sub.submit_ofdpa_probe_raw(ROCKER_CMD_OF_DPA_FLOW_ADD),
        Ok(ROCKER_BOGUS_MAGIC)
    );
    assert_eq!(
        sub.last_ofdpa_record(),
        (ROCKER_CMD_OF_DPA_FLOW_ADD, ROCKER_BOGUS_MAGIC)
    );

    assert_eq!(
        sub.submit_ofdpa_probe_raw(ROCKER_CMD_GET_PORT_SETTINGS),
        Ok(ROCKER_BOGUS_MAGIC)
    );
    assert_eq!(sub.telemetry_snapshot().ofdpa_probes, 2);
    assert_eq!(sub.query_switch_info_raw().cmd_probes, 2);
}

#[test]
fn test_m164_05_read_status_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciRockerSubsystem::new();
    sub.attach_pci_presence(true, ROCKER_BOGUS_MAGIC, ROCKER_DEFAULT_SWITCH_ID, 4, 33);

    let expected = sub.format_status_snapshot();
    assert!(expected.starts_with(
        "Rocker 1b36:0006 hw_pci=1 vtd_domain=33 iova=0x4a000000 ports=4 magic=0xdeadbabe switch_id=0x52584e5500000033"
    ));
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 19];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 6];
    assert_eq!(sub.read_at(0, &mut head), Ok(6));
    assert_eq!(&head, b"Rocker");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(
        sub.read_status_bytes(expected.len() + 64, &mut head),
        Ok(0)
    );
}

#[test]
fn test_m164_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciRockerSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, ROCKER_BOGUS_MAGIC, ROCKER_DEFAULT_SWITCH_ID, 4, 33);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_switch_info_raw();
    assert_eq!(
        (info.vendor_id, info.device_id, info.phys_ports, info.bogus_magic),
        (0x1b36, 0x0006, 4, ROCKER_BOGUS_MAGIC)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(
        sub.submit_ofdpa_probe_raw(ROCKER_CMD_OF_DPA_FLOW_ADD),
        Ok(ROCKER_BOGUS_MAGIC)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=33 ports=4 magic=0xdeadbabe switch_id=0x52584e5500000033 info_queries=1 ofdpa_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m164_07_ioctl_dev_rocker0_get_info_and_ofdpa_probe() {
    let sub = PciRockerSubsystem::new();
    sub.attach_pci_presence(true, ROCKER_BOGUS_MAGIC, ROCKER_DEFAULT_SWITCH_ID, 4, 33);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(16407, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [ROCKER_IOC_GET_INFO, ROCKER_IOC_OFDPA_PROBE] {
        assert_eq!(sub.ioctl_dev_rocker0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_rocker0(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    assert_eq!(
        sub.ioctl_dev_rocker0(ROCKER_IOC_GET_INFO, va, &proc),
        Ok(0)
    );
    let info_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va, ROCKER_INFO_WIRE_LEN)
        .unwrap();
    let info_out = RockerInfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (
            info_out.vendor_id,
            info_out.device_id,
            info_out.vtd_domain,
            info_out.phys_ports,
            info_out.hw_online,
            info_out.bogus_magic,
            info_out.cmd_probes,
            info_out.switch_id,
        ),
        (0x1b36, 0x0006, 33, 4, 1, 0xDEAD_BABE, 0, 0x5258_4E55_0000_0033)
    );

    let probe_add = RockerOfdpaProbeWire::new_req(
        ROCKER_CMD_OF_DPA_FLOW_ADD,
        ROCKER_OF_DPA_TABLE_ID_BRIDGING,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x40, &probe_add.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_rocker0(ROCKER_IOC_OFDPA_PROBE, va + 0x40, &proc),
        Ok(0)
    );
    let probe_add_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 0x40, ROCKER_OFDPA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        RockerOfdpaProbeWire::decode(&probe_add_raw),
        Some(RockerOfdpaProbeWire::new(
            ROCKER_CMD_OF_DPA_FLOW_ADD,
            ROCKER_OF_DPA_TABLE_ID_BRIDGING,
            ROCKER_BOGUS_MAGIC,
        ))
    );

    let probe_grp = RockerOfdpaProbeWire::new_req(
        ROCKER_CMD_OF_DPA_GROUP_ADD,
        ROCKER_OF_DPA_TABLE_ID_UNICAST_ROUTING,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x60, &probe_grp.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_rocker(ROCKER_IOC_OFDPA_PROBE, va + 0x60, &proc),
        Ok(0)
    );

    let bad_req = RockerOfdpaProbeWire::new_req(ROCKER_CMD_INVALID, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x80, &bad_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_rocker0(ROCKER_IOC_OFDPA_PROBE, va + 0x80, &proc),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_snapshot().ofdpa_probes, 2);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}

#[test]
fn test_m164_08_telemetry_snapshot_initial_defaults_and_custom_switch_identity() {
    let snap_init = PciRockerBsdTelemetrySnapshot::default();
    assert_eq!(snap_init, PciRockerBsdTelemetrySnapshot::initial());
    assert_eq!(
        snap_init.format_sysctl_summary(false, 0),
        "hw_pci=0 vtd_domain=33 ports=4 magic=0xdeadbabe switch_id=0x52584e5500000033 info_queries=0 ofdpa_probes=0 seqlock_seq=0"
    );

    let sub = PciRockerSubsystem::default();
    sub.attach_pci_presence(true, 0xCAFE_1648, 0x1122_3344_5566_7788, 16, 33);
    assert_eq!(
        sub.submit_ofdpa_probe_raw(ROCKER_CMD_OF_DPA_FLOW_MOD),
        Ok(0xCAFE_1648)
    );
    let snap = sub.telemetry_snapshot();
    assert_eq!(
        (snap.bogus_magic, snap.switch_id, snap.phys_ports),
        (0xCAFE_1648, 0x1122_3344_5566_7788, 16)
    );
}
