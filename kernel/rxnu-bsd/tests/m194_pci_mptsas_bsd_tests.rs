//! Stage M194 (`v37.4.0`, Phase XXXIX) — External Host Integration Tests for BSD `/dev/mptsas0`
//! (`PciMptsasSubsystem`), LSI `SAS1068E` Fusion-MPT SAS (`mptsas1068`, `1000:0054`, Secondary PCIe
//! Bus `06:00.0` behind `00:1e.5` `pcie-root-port` `rp6`, Intel VT-d Domain `39`,
//! `IOVA = 0x5000_0000`) Presence Attach, `MptsasInfoWire` (`40B`) & `MptsasDmaProbeWire` (`32B`)
//! Codecs, Deterministic MPI `INQUIRY` (`op = 1`) & `READ CAPACITY(10)` (`op = 2`) Fallback,
//! Superuser `Eperm` & Invalid Op/Target `Einval` Guards, Hardware Hook Bridge Invocation, Status
//! Snapshot Reads, `/dev/mptsas0` `ioctl`s, Monotonic Even-Parity `SeqLock` Telemetry, and
//! `sysctl [1, 275]` (`kern.pci_mptsas_summary`).

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_mptsas::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m194_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_mptsas_hw_info() -> Option<(u8, u64, u64, u64, u64)> {
        Some((8, 0x5258_4E55_ABCD_0039, 16384, 16384, 0x5000_8000))
    }

    fn mock_mptsas_hw_probe(op: u32, target_id: u32, probe_tag: u64) -> Option<(u32, u32, u64)> {
        match op {
            MPTSAS_PROBE_OP_INQUIRY => {
                Some((0, 31, u64::from_le_bytes(*b"LSI-SAS1") ^ u64::from(target_id)))
            }
            MPTSAS_PROBE_OP_READ_CAPACITY10 => {
                Some((0, 32, 16384 + (probe_tag & 0xFF) + u64::from(target_id)))
            }
            _ => None,
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(Some(mock_mptsas_hw_info), Some(mock_mptsas_hw_probe));
    assert!(has_hw_pci_mptsas());

    GLOBAL_PCI_MPTSAS.reset_for_test();
    assert!(GLOBAL_PCI_MPTSAS.hw_attached());

    let mut info_buf = [0u8; MPTSAS_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_MPTSAS.ioctl(1, 0, MPTSAS_IOC_GET_INFO, &mut info_buf),
        Ok(MPTSAS_INFO_WIRE_LEN)
    );
    assert_eq!(
        MptsasInfoWire::decode(&info_buf).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 8, 1, 0x5258_4E55_ABCD_0039, 16384, 16384, 0x5000_8000)
    );

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 2, 0xAAAA_5555_0000_0040)
            .encode();
    assert_eq!(
        GLOBAL_PCI_MPTSAS.ioctl(94, 0, MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Ok(MPTSAS_DMA_PROBE_WIRE_LEN)
    );
    let probe_res = MptsasDmaProbeWire::decode(&probe_buf).unwrap();
    assert_eq!(
        (
            probe_res.out_ioc_status,
            probe_res.out_mpi_cmds_completed,
            probe_res.out_product_or_blocks,
        ),
        (0, 32, 16384 + 0x40 + 2)
    );
    assert_eq!(GLOBAL_PCI_MPTSAS.mpi_cmds_completed(), 32);
    assert_eq!(
        GLOBAL_PCI_MPTSAS.last_probe_record(),
        (94, 2, 2, 0xAAAA_5555_0000_0040, 0, 32, 16384 + 0x40 + 2)
    );

    register_pci_mptsas_hw_hooks(None, None);
    assert!(!has_hw_pci_mptsas());
    GLOBAL_PCI_MPTSAS.reset_for_test();
    assert!(!GLOBAL_PCI_MPTSAS.hw_attached());
    assert_eq!(GLOBAL_PCI_MPTSAS.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_MPTSAS.telemetry_snapshot().mpi_probes, 0);
    assert_eq!(GLOBAL_PCI_MPTSAS.mpi_cmds_completed(), 0);
}

#[test]
fn test_m194_07_format_status_chunked_reads_and_poll_readiness() {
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

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "MPTSAS0 1000:0054 hw_pci=1 vtd_domain=39 pci_bus=6 ports=8 iova=0x50000000 bar1_len=16384 sas_addr=0x52584e5500000039 target0_blocks=2048 info_queries=0 mpi_probes=0\n"
    );
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 13];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 7];
    assert_eq!(sub.read_at(0, &mut head), Ok(7));
    assert_eq!(&head, b"MPTSAS0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m194_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=39 pci_bus=6 ports=8 info_queries=0 mpi_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; MPTSAS_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_GET_INFO, &mut info_buf), Ok(MPTSAS_INFO_WIRE_LEN));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, 0x1357_9BDF_2468_ACE0).encode();
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_DMA_PROBE, &mut probe_buf), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=39 pci_bus=6 ports=8 info_queries=1 mpi_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=39 pci_bus=6 ports=8 info_queries=0 mpi_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m194_09_bsd_process_va_ioctl_dev_mptsas0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::default();
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19401, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(19402, 501, Arc::clone(&vfs), false);

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, 0x0102_0304_0506_0708).encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Ok(MPTSAS_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        MptsasDmaProbeWire::decode(&probe_buf).unwrap().out_product_or_blocks,
        u64::from_le_bytes(*b"LSI-SAS1")
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F30_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F30_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [MPTSAS_IOC_GET_INFO, MPTSAS_IOC_DMA_PROBE] {
        assert_eq!(sub.ioctl_dev_mptsas0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_mptsas0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_mptsas0(MPTSAS_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, MPTSAS_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        MptsasInfoWire::decode(&raw_info).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 6, 1, 0x5258_4E55_0000_0039, 16384, 2048, 0x5000_0000)
    );

    let req =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, 0xCAFE_F00D_BAAD_BEEF)
            .encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_mptsas0(MPTSAS_IOC_DMA_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_mptsas0(MPTSAS_IOC_DMA_PROBE, root_va + 0x40, &root_proc), Ok(0));
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, MPTSAS_DMA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        MptsasDmaProbeWire::decode(&raw_probe),
        Some(MptsasDmaProbeWire::new(
            MPTSAS_PROBE_OP_READ_CAPACITY10,
            0,
            0xCAFE_F00D_BAAD_BEEF,
            0,
            2,
            2048,
        ))
    );

    let req2 =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 1, 0x8877_6655_4433_2211).encode();
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &req2).unwrap();
    assert_eq!(sub.ioctl_dev_mptsas(MPTSAS_IOC_DMA_PROBE, root_va + 0x80, &root_proc), Ok(0));
}

#[test]
fn test_m194_10_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = Arc::new(PciMptsasSubsystem::new());
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_hba_info_raw();
                let op = if step % 2 == 0 {
                    MPTSAS_PROBE_OP_INQUIRY
                } else {
                    MPTSAS_PROBE_OP_READ_CAPACITY10
                };
                let target_id = step % MPTSAS_MAX_TARGETS;
                let tag = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_dma_probe_raw(19400 + tid, 0, op, target_id, tag)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!((snap.vtd_domain, snap.pci_bus, snap.ports), (39, 6, 8));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.mpi_probes), (64, 64));
    assert_eq!(sub.mpi_cmds_completed(), 64);
}
