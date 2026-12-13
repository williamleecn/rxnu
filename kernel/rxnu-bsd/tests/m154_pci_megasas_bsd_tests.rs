//! Stage M154 (`v29.4.0`, Phase XXXI) — External Host Integration Tests for BSD `/dev/megasas0`
//! (`PciMegasasSubsystem`), LSI Logic / Broadcom `MegaRAID SAS 2108` (`megasas-gen2`, `1000:0079`,
//! Intel VT-d Domain `31`, `IOVA = 0x4800_0000`) Presence Attach, `MegasasInfoWire` (20B) &
//! `MegasasDcmdProbeWire` (8B) Codecs, MFI `MR_DCMD_CTRL_GET_INFO` (`0x0101_0000`) Probe & Zero
//! Opcode `Einval` Guard, Status Snapshot Reads, `/dev/megasas0` `ioctl`s, Even-Parity `SeqLock`
//! Telemetry, and `sysctl [1, 235]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_megasas::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m154_01_pci_megasas_constants() {
    assert_eq!(DEV_MEGASAS0_PATH, "/dev/megasas0");
    assert_eq!(KERN_PCI_MEGASAS_SUMMARY_OID, 235);
    assert_eq!(CTL_KERN_PCI_MEGASAS_SUMMARY, 235);
    assert_eq!(MEGASAS_VTD_DOMAIN_ID, 31);
    assert_eq!(MEGASAS_DMA_IOVA_BASE, 0x4800_0000);
    assert_eq!((MEGASAS_VENDOR_ID, MEGASAS_DEVICE_ID), (0x1000, 0x0079));
    assert_eq!(MFI_DCMD_CTRL_GET_INFO, 0x0101_0000);
    assert_eq!(
        (
            MFI_STAT_OK,
            MFI_FWSTATE_READY,
            MFI_FWSTATE_OPERATIONAL,
            MEGASAS_DEFAULT_FW_STATE,
        ),
        (0x0000_0000, 0xB000_0000, 0xC000_0000, 0xC000_0000)
    );
    assert_eq!(
        (MEGASAS_DEFAULT_MAX_CMDS, MEGASAS_DEFAULT_MAX_SGE),
        (128, 128)
    );
    assert_eq!(
        (MEGASAS_INFO_WIRE_LEN, MEGASAS_DCMD_PROBE_WIRE_LEN),
        (20, 8)
    );
    assert_eq!(
        (MEGASAS_IOC_GET_INFO, MEGASAS_IOC_DCMD_PROBE),
        (0x4014_4D01, 0xC008_4D02)
    );
}

#[test]
fn test_m154_02_megasas_info_20b_and_dcmd_probe_8b_wire_codecs() {
    assert_eq!((MegasasInfoWire::SIZE, MEGASAS_INFO_WIRE_LEN), (20, 20));
    assert_eq!(
        (MegasasDcmdProbeWire::SIZE, MEGASAS_DCMD_PROBE_WIRE_LEN),
        (8, 8)
    );

    let info = MegasasInfoWire::new(0x1000, 0x0079, 31, 1008, 80, 1, MFI_FWSTATE_OPERATIONAL, 4);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 20);
    assert_eq!(MegasasInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        MegasasInfoWire::decode(&MegasasInfoWire::zeroed().encode()),
        Some(MegasasInfoWire::default())
    );
    assert_eq!(MegasasInfoWire::decode(&info_bytes[..19]), None);
    assert_eq!(MegasasInfoWire::decode(&[]), None);

    let probe = MegasasDcmdProbeWire::new(MFI_DCMD_CTRL_GET_INFO, MFI_STAT_OK);
    let probe_bytes = probe.encode();
    assert_eq!(probe_bytes.len(), 8);
    assert_eq!(MegasasDcmdProbeWire::decode(&probe_bytes), Some(probe));

    let req = MegasasDcmdProbeWire::new_req(MFI_DCMD_CTRL_GET_INFO);
    assert_eq!((req.dcmd_opcode, req.out_status), (0x0101_0000, 0));
    assert_eq!(MegasasDcmdProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(
        MegasasDcmdProbeWire::decode(&MegasasDcmdProbeWire::zeroed().encode()),
        Some(MegasasDcmdProbeWire::default())
    );
    assert_eq!(MegasasDcmdProbeWire::decode(&probe_bytes[..7]), None);
    assert_eq!(MegasasDcmdProbeWire::decode(&[]), None);
}

#[test]
fn test_m154_03_attach_pci_presence_and_query_hba_info_raw() {
    let sub = PciMegasasSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, MEGASAS_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, 31);
    assert!(sub.hw_attached());

    let info = sub.query_hba_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.max_cmds,
            info.max_sge,
            info.hw_online,
            info.fw_state,
            info.dcmd_count,
        ),
        (0x1000, 0x0079, 31, 1008, 80, 1, 0xC000_0000, 0)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero capability fields fall back to canonical MFI Gen2 operational defaults & VT-d Domain `31`.
    sub.attach_pci_presence(false, 0, 0, 0, 0);
    let fallback = sub.query_hba_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.fw_state,
            fallback.max_cmds,
            fallback.max_sge,
        ),
        (
            0,
            MEGASAS_VTD_DOMAIN_ID,
            MEGASAS_DEFAULT_FW_STATE,
            MEGASAS_DEFAULT_MAX_CMDS,
            MEGASAS_DEFAULT_MAX_SGE,
        )
    );
}

#[test]
fn test_m154_04_submit_dcmd_probe_raw_zero_opcode_einval_and_valid_opcodes() {
    let sub = PciMegasasSubsystem::new();
    sub.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, 31);
    let seq_before = sub.telemetry_sequence();

    // Zero MFI DCMD opcode fails with `Einval` without mutating `SeqLock` sequence or counters.
    assert_eq!(sub.submit_dcmd_probe_raw(0), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().dcmd_probes, 0);
    assert_eq!(sub.last_dcmd_record(), (0, MFI_STAT_OK));

    assert_eq!(
        sub.submit_dcmd_probe_raw(MFI_DCMD_CTRL_GET_INFO),
        Ok(MFI_STAT_OK)
    );
    assert_eq!(
        sub.last_dcmd_record(),
        (MFI_DCMD_CTRL_GET_INFO, MFI_STAT_OK)
    );

    assert_eq!(sub.submit_dcmd_probe_raw(0x0301_0000), Ok(MFI_STAT_OK));
    assert_eq!(sub.telemetry_snapshot().dcmd_probes, 2);
    assert_eq!(sub.query_hba_info_raw().dcmd_count, 2);
}

#[test]
fn test_m154_05_read_status_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciMegasasSubsystem::new();
    sub.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, 31);

    let expected = sub.format_status_snapshot();
    assert!(expected.starts_with(
        "LsiMegaSAS2108 1000:0079 hw_pci=1 vtd_domain=31 iova=0x48000000 fw_state=0xc0000000 max_cmds=1008 max_sge=80"
    ));
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 23];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 14];
    assert_eq!(sub.read_at(0, &mut head), Ok(14));
    assert_eq!(&head, b"LsiMegaSAS2108");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(
        sub.read_status_bytes(expected.len() + 64, &mut head),
        Ok(0)
    );
}

#[test]
fn test_m154_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciMegasasSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, 31);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_hba_info_raw();
    assert_eq!(
        (info.vendor_id, info.device_id, info.max_cmds, info.max_sge),
        (0x1000, 0x0079, 1008, 80)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(
        sub.submit_dcmd_probe_raw(MFI_DCMD_CTRL_GET_INFO),
        Ok(MFI_STAT_OK)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=31 fw_state=0xc0000000 max_cmds=1008 max_sge=80 info_queries=1 dcmd_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m154_07_ioctl_dev_megasas0_get_info_and_dcmd_probe() {
    let sub = PciMegasasSubsystem::new();
    sub.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, 31);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(15407, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [MEGASAS_IOC_GET_INFO, MEGASAS_IOC_DCMD_PROBE] {
        assert_eq!(sub.ioctl_dev_megasas0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_megasas0(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    assert_eq!(
        sub.ioctl_dev_megasas0(MEGASAS_IOC_GET_INFO, va, &proc),
        Ok(0)
    );
    let info_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va, MEGASAS_INFO_WIRE_LEN)
        .unwrap();
    let info_out = MegasasInfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (
            info_out.vendor_id,
            info_out.device_id,
            info_out.vtd_domain,
            info_out.max_cmds,
            info_out.max_sge,
            info_out.hw_online,
            info_out.fw_state,
            info_out.dcmd_count,
        ),
        (0x1000, 0x0079, 31, 1008, 80, 1, 0xC000_0000, 0)
    );

    let probe_ctrl = MegasasDcmdProbeWire::new_req(MFI_DCMD_CTRL_GET_INFO);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x40, &probe_ctrl.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_megasas0(MEGASAS_IOC_DCMD_PROBE, va + 0x40, &proc),
        Ok(0)
    );
    let probe_ctrl_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 0x40, MEGASAS_DCMD_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        MegasasDcmdProbeWire::decode(&probe_ctrl_raw),
        Some(MegasasDcmdProbeWire::new(MFI_DCMD_CTRL_GET_INFO, MFI_STAT_OK))
    );

    let probe_ld = MegasasDcmdProbeWire::new_req(0x0301_0000);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x60, &probe_ld.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_megasas(MEGASAS_IOC_DCMD_PROBE, va + 0x60, &proc),
        Ok(0)
    );

    let bad_req = MegasasDcmdProbeWire::new_req(0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x80, &bad_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_megasas0(MEGASAS_IOC_DCMD_PROBE, va + 0x80, &proc),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_snapshot().dcmd_probes, 2);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}

#[test]
fn test_m154_08_telemetry_snapshot_initial_defaults_and_ready_state_update() {
    let snap_init = PciMegasasBsdTelemetrySnapshot::default();
    assert_eq!(snap_init, PciMegasasBsdTelemetrySnapshot::initial());
    assert_eq!(
        snap_init.format_sysctl_summary(false, 0),
        "hw_pci=0 vtd_domain=31 fw_state=0xc0000000 max_cmds=128 max_sge=128 info_queries=0 dcmd_probes=0 seqlock_seq=0"
    );

    let sub = PciMegasasSubsystem::default();
    sub.attach_pci_presence(true, MFI_FWSTATE_READY, 256, 64, 31);
    assert_eq!(
        sub.submit_dcmd_probe_raw(MFI_DCMD_CTRL_GET_INFO),
        Ok(MFI_STAT_OK)
    );
    assert_eq!(sub.telemetry_snapshot().fw_state, MFI_FWSTATE_READY);
}
