#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — External Host Integration Tests for BSD `/dev/mptsas0`
//! (`PciMptsasSubsystem`) Codecs, Presence, MPI `INQUIRY` / `READ CAPACITY(10)`, and Guards
//! (Part 1: `01..05`).

use std::sync::Mutex;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_mptsas::*;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m194_01_pci_mptsas_constants_and_wire_codecs() {
    assert_eq!(DEV_MPTSAS0_PATH, "/dev/mptsas0");
    assert_eq!(KERN_PCI_MPTSAS_SUMMARY_OID, 275);
    assert_eq!(CTL_KERN_PCI_MPTSAS_SUMMARY, 275);
    assert_eq!((MPTSAS_BSD_VENDOR_ID, MPTSAS_BSD_DEVICE_ID), (0x1000, 0x0054));
    assert_eq!((MPTSAS_VENDOR_ID, MPTSAS_DEVICE_ID), (0x1000, 0x0054));
    assert_eq!((MPTSAS_VTD_DOMAIN_ID, MPTSAS_SECONDARY_BUS_DEFAULT), (39, 6));
    assert_eq!(MPTSAS_PORTS_DEFAULT, 8);
    assert_eq!(
        (
            MPTSAS_SAS_ADDRESS_DEFAULT,
            MPTSAS_BAR1_LEN_BYTES_DEFAULT,
            MPTSAS_TARGET0_BLOCKS_DEFAULT,
            MPTSAS_DMA_IOVA_BASE_DEFAULT,
        ),
        (0x5258_4E55_0000_0039, 16384, 2048, 0x5000_0000)
    );
    assert_eq!((MPTSAS_PROBE_OP_INQUIRY, MPTSAS_PROBE_OP_READ_CAPACITY10), (1, 2));
    assert_eq!((MPTSAS_INFO_WIRE_LEN, MPTSAS_DMA_PROBE_WIRE_LEN), (40, 32));
    assert_eq!((MPTSAS_IOC_GET_INFO, MPTSAS_IOC_DMA_PROBE), (0x4028_5301, 0xC020_5302));

    let info = MptsasInfoWire::new(
        0x1000,
        0x0054,
        39,
        6,
        1,
        0x5258_4E55_0000_0039,
        16384,
        2048,
        0x5000_0000,
    );
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 40);
    assert_eq!(&info_raw[0..2], &0x1000u16.to_le_bytes());
    assert_eq!(&info_raw[2..4], &0x0054u16.to_le_bytes());
    assert_eq!(&info_raw[4..6], &39u16.to_le_bytes());
    assert_eq!((info_raw[6], info_raw[7]), (6, 1));
    assert_eq!(&info_raw[8..16], &0x5258_4E55_0000_0039u64.to_le_bytes());
    assert_eq!(&info_raw[16..24], &16384u64.to_le_bytes());
    assert_eq!(&info_raw[24..32], &2048u64.to_le_bytes());
    assert_eq!(&info_raw[32..40], &0x5000_0000u64.to_le_bytes());
    assert_eq!(MptsasInfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        MptsasInfoWire::decode(&MptsasInfoWire::zeroed().encode()),
        Some(MptsasInfoWire::default())
    );
    assert_eq!(MptsasInfoWire::decode(&info_raw[..39]), None);
    assert_eq!(MptsasInfoWire::decode(&[]), None);

    let prod_word = u64::from_le_bytes(*b"LSI-SAS1");
    let probe = MptsasDmaProbeWire::new(MPTSAS_PROBE_OP_INQUIRY, 0, 0x5258_4E55_5341_5330, 0, 7, prod_word);
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 32);
    assert_eq!(&probe_raw[0..4], &1u32.to_le_bytes());
    assert_eq!(&probe_raw[4..8], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[8..16], &0x5258_4E55_5341_5330u64.to_le_bytes());
    assert_eq!(&probe_raw[16..20], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[20..24], &7u32.to_le_bytes());
    assert_eq!(&probe_raw[24..32], &prod_word.to_le_bytes());
    assert_eq!(MptsasDmaProbeWire::decode(&probe_raw), Some(probe));

    let req = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 3, 0xCAFE_BABE_1000_0054);
    assert_eq!(
        (
            req.op,
            req.target_id,
            req.probe_tag,
            req.out_ioc_status,
            req.out_mpi_cmds_completed,
            req.out_product_or_blocks,
        ),
        (2, 3, 0xCAFE_BABE_1000_0054, 0, 0, 0)
    );
    assert_eq!(MptsasDmaProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(MptsasDmaProbeWire::decode(&probe_raw[..31]), None);
    assert_eq!(MptsasDmaProbeWire::decode(&[]), None);
}

#[test]
fn test_m194_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    // Undersized buffer returns Einval without incrementing info_queries or SeqLock.
    let mut short_buf = [0u8; 39];
    assert_eq!(sub.ioctl(100, 501, MPTSAS_IOC_GET_INFO, &mut short_buf), Err(Errno::Einval));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().info_queries), (0, 0));

    // Unprivileged caller (euid 501) can query MPTSAS_IOC_GET_INFO cleanly.
    let mut info_buf = [0u8; MPTSAS_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(100, 501, MPTSAS_IOC_GET_INFO, &mut info_buf), Ok(MPTSAS_INFO_WIRE_LEN));
    assert_eq!(
        MptsasInfoWire::decode(&info_buf).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 6, 0, 0x5258_4E55_0000_0039, 16384, 2048, 0x5000_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Attach live PCIe secondary bus presence behind 00:1e.5 rp6 and verify GET_INFO updates.
    sub.attach_pci_presence(true, 7, 0x5258_4E55_1068_0039, 32768, 4096, 0x5010_0000, 39);
    assert!(sub.hw_attached());
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_GET_INFO, &mut info_buf), Ok(MPTSAS_INFO_WIRE_LEN));
    assert_eq!(
        MptsasInfoWire::decode(&info_buf).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 7, 1, 0x5258_4E55_1068_0039, 32768, 4096, 0x5010_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    // Zero capability fields fall back cleanly to canonical Stage M194 defaults.
    sub.attach_pci_presence(false, 0, 0, 0, 0, 0, 0);
    assert_eq!(
        sub.query_controller_info_raw(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 6, 0, 0x5258_4E55_0000_0039, 16384, 2048, 0x5000_0000)
    );
}

#[test]
fn test_m194_03_dma_probe_inquiry_and_read_capacity10_deterministic_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );
    assert_eq!(sub.mpi_cmds_completed(), 0);
    let expected_prod = u64::from_le_bytes(*b"LSI-SAS1");

    // 1. INQUIRY (op = 1) on target 0 and target 7.
    let tag1 = 0x1122_3344_5566_7788u64;
    let mut p1 = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, tag1).encode();
    assert_eq!(sub.ioctl(10, 0, MPTSAS_IOC_DMA_PROBE, &mut p1), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        MptsasDmaProbeWire::decode(&p1).unwrap(),
        MptsasDmaProbeWire::new(1, 0, tag1, 0, 1, expected_prod)
    );

    let tag2 = 0x99AA_BBCC_DDEE_FF00u64;
    let mut p2 = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 7, tag2).encode();
    assert_eq!(sub.ioctl(11, 0, MPTSAS_IOC_DMA_PROBE, &mut p2), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        MptsasDmaProbeWire::decode(&p2).unwrap(),
        MptsasDmaProbeWire::new(1, 7, tag2, 0, 2, expected_prod)
    );

    // 2. READ_CAPACITY10 (op = 2) returns target0_blocks (default 2048, then custom 8192).
    let tag3 = 0xDEAD_BEEF_CAFE_F00Du64;
    let mut p3 = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, tag3).encode();
    assert_eq!(sub.ioctl(12, 0, MPTSAS_IOC_DMA_PROBE, &mut p3), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        MptsasDmaProbeWire::decode(&p3).unwrap(),
        MptsasDmaProbeWire::new(2, 0, tag3, 0, 3, 2048)
    );

    sub.attach_pci_presence(true, 6, MPTSAS_SAS_ADDRESS_DEFAULT, 16384, 8192, 0x5000_0000, 39);
    let tag4 = 0x0102_0304_0506_0708u64;
    let mut p4 = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 4, tag4).encode();
    assert_eq!(sub.ioctl(13, 0, MPTSAS_IOC_DMA_PROBE, &mut p4), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        MptsasDmaProbeWire::decode(&p4).unwrap(),
        MptsasDmaProbeWire::new(2, 4, tag4, 0, 4, 8192)
    );

    assert_eq!(sub.mpi_cmds_completed(), 4);
    assert_eq!(sub.telemetry_snapshot().mpi_probes, 4);
    assert_eq!(sub.last_probe_record(), (13, 2, 4, tag4, 0, 4, 8192));
}

#[test]
fn test_m194_04_dma_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf = MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, 0xABCD).encode();
    assert_eq!(sub.ioctl(500, 501, MPTSAS_IOC_DMA_PROBE, &mut req_buf), Err(Errno::Eperm));
    assert_eq!(
        sub.submit_dma_probe_raw(500, 1000, MPTSAS_PROBE_OP_READ_CAPACITY10, 0, 0xABCD),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.ioctl_for_proc(None, MPTSAS_IOC_DMA_PROBE, &mut req_buf), Err(Errno::Eperm));

    // Failed Eperm attempts must never increment mpi_probes, mpi_cmds_completed, or SeqLock.
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().mpi_probes, 0);
    assert_eq!(sub.mpi_cmds_completed(), 0);
}

#[test]
fn test_m194_05_dma_probe_invalid_opcode_and_target_id_einval_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    // 1. Invalid op not in {1, 2} -> Einval
    for bad_op in [0u32, 3u32, 0xFFFFu32, u32::MAX] {
        let mut buf = MptsasDmaProbeWire::new_req(bad_op, 0, 0x1234).encode();
        assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_DMA_PROBE, &mut buf), Err(Errno::Einval));
    }

    // 2. target_id >= 8 -> Einval for both op = 1 and op = 2
    for bad_target in [8u32, 9u32, 16u32, 255u32, u32::MAX] {
        for op in [MPTSAS_PROBE_OP_INQUIRY, MPTSAS_PROBE_OP_READ_CAPACITY10] {
            let mut buf = MptsasDmaProbeWire::new_req(op, bad_target, 0x1234).encode();
            assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_DMA_PROBE, &mut buf), Err(Errno::Einval));
        }
    }

    // 3. Undersized ioctl buffer -> Einval; unknown command -> Enotty
    let mut tiny = [0u8; 31];
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_DMA_PROBE, &mut tiny), Err(Errno::Einval));
    let mut full = [0u8; 40];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().mpi_probes), (seq_before, 0));
}
