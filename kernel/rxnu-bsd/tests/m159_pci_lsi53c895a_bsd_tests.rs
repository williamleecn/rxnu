//! Stage M159 (`v30.4.0`, Phase XXXII) — External Host Integration Tests for BSD `/dev/lsi0`
//! (`PciLsi53c895aSubsystem`), LSI Logic / Symbios `53C895A` Ultra2 Wide SCSI HBA (`lsi53c895a`,
//! `1000:0012`, Intel VT-d Domain `32`, `IOVA = 0x4900_0000`) Presence Attach, `Lsi53cInfoWire`
//! (`20B`) & `Lsi53cScriptsProbeWire` (`8B`) Codecs, SCRIPTS SRAM & `SCSI_OP_INQUIRY` (`0x12`)
//! Probe & Invalid `0xFF` Opcode `Einval` Guard, Status Snapshot Reads, `/dev/lsi0` `ioctl`s,
//! Even-Parity `SeqLock` Telemetry, and `sysctl [1, 240]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_lsi53c895a::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m159_01_pci_lsi53c895a_constants() {
    assert_eq!(DEV_LSI0_PATH, "/dev/lsi0");
    assert_eq!(KERN_PCI_LSI53C895A_SUMMARY_OID, 240);
    assert_eq!(CTL_KERN_PCI_LSI53C895A_SUMMARY, 240);
    assert_eq!(LSI53C_VTD_DOMAIN_ID, 32);
    assert_eq!(LSI53C_DMA_IOVA_BASE, 0x4900_0000);
    assert_eq!((LSI53C_VENDOR_ID, LSI53C_DEVICE_ID), (0x1000, 0x0012));
    assert_eq!(
        (SCSI_OP_INQUIRY, SCSI_OP_TEST_UNIT_READY, SCSI_OP_INVALID),
        (0x12, 0x00, 0xFF)
    );
    assert_eq!(
        (
            LSI_SCRATCHA_MAGIC,
            LSI53C_DEFAULT_INITIATOR_ID,
            LSI53C_DEFAULT_SCRATCHA_SIG,
            LSI53C_DEFAULT_SRAM_BYTES,
        ),
        (0x5343_5349, 7, 0x5343_5349, 8192)
    );
    assert_eq!(
        (LSI53C_INFO_WIRE_LEN, LSI53C_SCRIPTS_PROBE_WIRE_LEN),
        (20, 8)
    );
    assert_eq!(
        (LSI53C_IOC_GET_INFO, LSI53C_IOC_SCRIPTS_PROBE),
        (0x4014_4C01, 0xC008_4C02)
    );
}

#[test]
fn test_m159_02_lsi53c_info_20b_and_scripts_probe_8b_wire_codecs() {
    assert_eq!((Lsi53cInfoWire::SIZE, LSI53C_INFO_WIRE_LEN), (20, 20));
    assert_eq!(
        (Lsi53cScriptsProbeWire::SIZE, LSI53C_SCRIPTS_PROBE_WIRE_LEN),
        (8, 8)
    );

    let info = Lsi53cInfoWire::new(0x1000, 0x0012, 32, 7, 1, LSI_SCRATCHA_MAGIC, 8192, 4);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 20);
    assert_eq!(Lsi53cInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        Lsi53cInfoWire::decode(&Lsi53cInfoWire::zeroed().encode()),
        Some(Lsi53cInfoWire::default())
    );
    assert_eq!(Lsi53cInfoWire::decode(&info_bytes[..19]), None);
    assert_eq!(Lsi53cInfoWire::decode(&[]), None);

    let probe = Lsi53cScriptsProbeWire::new(SCSI_OP_INQUIRY, 0, LSI_SCRATCHA_MAGIC);
    let probe_bytes = probe.encode();
    assert_eq!(probe_bytes.len(), 8);
    assert_eq!(
        Lsi53cScriptsProbeWire::decode(&probe_bytes),
        Some(probe)
    );

    let req = Lsi53cScriptsProbeWire::new_req(SCSI_OP_INQUIRY, 2);
    assert_eq!(
        (req.scsi_opcode, req.target_id, req.out_scratcha_sig),
        (0x12, 2, 0)
    );
    assert_eq!(Lsi53cScriptsProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(
        Lsi53cScriptsProbeWire::decode(&Lsi53cScriptsProbeWire::zeroed().encode()),
        Some(Lsi53cScriptsProbeWire::default())
    );
    assert_eq!(Lsi53cScriptsProbeWire::decode(&probe_bytes[..7]), None);
    assert_eq!(Lsi53cScriptsProbeWire::decode(&[]), None);
}

#[test]
fn test_m159_03_attach_pci_presence_and_query_hba_info_raw() {
    let sub = PciLsi53c895aSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, LSI53C_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 7, LSI_SCRATCHA_MAGIC, 8192, 32);
    assert!(sub.hw_attached());

    let info = sub.query_hba_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.initiator_id,
            info.hw_online,
            info.scratcha_sig,
            info.sram_bytes,
            info.scripts_probes,
        ),
        (0x1000, 0x0012, 32, 7, 1, 0x5343_5349, 8192, 0)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero capability fields fall back to canonical Symbios 53C895A defaults & VT-d Domain `32`.
    sub.attach_pci_presence(false, 0, 0, 0, 0);
    let fallback = sub.query_hba_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.initiator_id,
            fallback.scratcha_sig,
            fallback.sram_bytes,
        ),
        (
            0,
            LSI53C_VTD_DOMAIN_ID,
            LSI53C_DEFAULT_INITIATOR_ID,
            LSI_SCRATCHA_MAGIC,
            LSI53C_DEFAULT_SRAM_BYTES,
        )
    );
}

#[test]
fn test_m159_04_submit_scripts_probe_raw_invalid_0xff_einval_and_valid_opcodes() {
    let sub = PciLsi53c895aSubsystem::new();
    sub.attach_pci_presence(true, 7, LSI_SCRATCHA_MAGIC, 8192, 32);
    let seq_before = sub.telemetry_sequence();

    // Invalid `0xFF` SCSI opcode fails with `Einval` without mutating `SeqLock` sequence or counters.
    assert_eq!(
        sub.submit_scripts_probe_raw(SCSI_OP_INVALID),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().scripts_probes, 0);
    assert_eq!(sub.last_scripts_record(), (0, LSI_SCRATCHA_MAGIC));

    assert_eq!(
        sub.submit_scripts_probe_raw(SCSI_OP_INQUIRY),
        Ok(LSI_SCRATCHA_MAGIC)
    );
    assert_eq!(
        sub.last_scripts_record(),
        (SCSI_OP_INQUIRY, LSI_SCRATCHA_MAGIC)
    );

    assert_eq!(
        sub.submit_scripts_probe_raw(SCSI_OP_TEST_UNIT_READY),
        Ok(LSI_SCRATCHA_MAGIC)
    );
    assert_eq!(sub.telemetry_snapshot().scripts_probes, 2);
    assert_eq!(sub.query_hba_info_raw().scripts_probes, 2);
}

#[test]
fn test_m159_05_read_status_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciLsi53c895aSubsystem::new();
    sub.attach_pci_presence(true, 7, LSI_SCRATCHA_MAGIC, 8192, 32);

    let expected = sub.format_status_snapshot();
    assert!(expected.starts_with(
        "Lsi53c895a 1000:0012 hw_pci=1 vtd_domain=32 iova=0x49000000 initiator_id=7 scratcha=0x53435349 sram_bytes=8192"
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

    let mut head = [0u8; 10];
    assert_eq!(sub.read_at(0, &mut head), Ok(10));
    assert_eq!(&head, b"Lsi53c895a");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(
        sub.read_status_bytes(expected.len() + 64, &mut head),
        Ok(0)
    );
}

#[test]
fn test_m159_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciLsi53c895aSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, 7, LSI_SCRATCHA_MAGIC, 8192, 32);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_hba_info_raw();
    assert_eq!(
        (info.vendor_id, info.device_id, info.initiator_id, info.sram_bytes),
        (0x1000, 0x0012, 7, 8192)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(
        sub.submit_scripts_probe_raw(SCSI_OP_INQUIRY),
        Ok(LSI_SCRATCHA_MAGIC)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=32 initiator_id=7 scratcha=0x53435349 sram_bytes=8192 info_queries=1 scripts_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m159_07_ioctl_dev_lsi0_get_info_and_scripts_probe() {
    let sub = PciLsi53c895aSubsystem::new();
    sub.attach_pci_presence(true, 7, LSI_SCRATCHA_MAGIC, 8192, 32);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(15907, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [LSI53C_IOC_GET_INFO, LSI53C_IOC_SCRIPTS_PROBE] {
        assert_eq!(sub.ioctl_dev_lsi0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_lsi0(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    assert_eq!(
        sub.ioctl_dev_lsi0(LSI53C_IOC_GET_INFO, va, &proc),
        Ok(0)
    );
    let info_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va, LSI53C_INFO_WIRE_LEN)
        .unwrap();
    let info_out = Lsi53cInfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (
            info_out.vendor_id,
            info_out.device_id,
            info_out.vtd_domain,
            info_out.initiator_id,
            info_out.hw_online,
            info_out.scratcha_sig,
            info_out.sram_bytes,
            info_out.scripts_probes,
        ),
        (0x1000, 0x0012, 32, 7, 1, 0x5343_5349, 8192, 0)
    );

    let probe_inq = Lsi53cScriptsProbeWire::new_req(SCSI_OP_INQUIRY, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x40, &probe_inq.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_lsi0(LSI53C_IOC_SCRIPTS_PROBE, va + 0x40, &proc),
        Ok(0)
    );
    let probe_inq_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 0x40, LSI53C_SCRIPTS_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        Lsi53cScriptsProbeWire::decode(&probe_inq_raw),
        Some(Lsi53cScriptsProbeWire::new(
            SCSI_OP_INQUIRY,
            0,
            LSI_SCRATCHA_MAGIC
        ))
    );

    let probe_tur = Lsi53cScriptsProbeWire::new_req(SCSI_OP_TEST_UNIT_READY, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x60, &probe_tur.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_lsi(LSI53C_IOC_SCRIPTS_PROBE, va + 0x60, &proc),
        Ok(0)
    );

    let bad_req = Lsi53cScriptsProbeWire::new_req(SCSI_OP_INVALID, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x80, &bad_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_lsi0(LSI53C_IOC_SCRIPTS_PROBE, va + 0x80, &proc),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_snapshot().scripts_probes, 2);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}

#[test]
fn test_m159_08_telemetry_snapshot_initial_defaults_and_custom_scratcha() {
    let snap_init = PciLsi53c895aBsdTelemetrySnapshot::default();
    assert_eq!(snap_init, PciLsi53c895aBsdTelemetrySnapshot::initial());
    assert_eq!(
        snap_init.format_sysctl_summary(false, 0),
        "hw_pci=0 vtd_domain=32 initiator_id=7 scratcha=0x53435349 sram_bytes=8192 info_queries=0 scripts_probes=0 seqlock_seq=0"
    );

    let sub = PciLsi53c895aSubsystem::default();
    sub.attach_pci_presence(true, 6, 0x5258_4E55, 4096, 32);
    assert_eq!(
        sub.submit_scripts_probe_raw(SCSI_OP_INQUIRY),
        Ok(0x5258_4E55)
    );
    assert_eq!(sub.telemetry_snapshot().scratcha_sig, 0x5258_4E55);
}
