//! Stage M199 (`v38.4.0`, Bicentennial Phase XL) — External Host Integration Tests for BSD
//! `/dev/em0` (`PciE100082545emSubsystem`), Intel `82545EM` Gigabit Ethernet (`e1000-82545em`,
//! `8086:100F`, Secondary PCIe Bus `07:00.0` behind `00:1e.6` `pcie-root-port` `rp7`, completing
//! full `Bus 0..=7` 8-bus ECAM, Intel VT-d Domain `40`, `IOVA = 0x5100_0000`), `Em82545InfoWire`
//! (`40B`) & `Em82545DmaProbeWire` (`32B`) Codecs, Deterministic EEPROM/PHY (`op = 1`) & TX DMA
//! Ring (`op = 2`) Fallback, `Eperm`/`Einval` Guards, Hardware Hook Bridge, Status Snapshot Reads,
//! `/dev/em0` `ioctl`s, Monotonic `SeqLock` Telemetry, and `sysctl [1, 280]`.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_e1000_82545em::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m199_01_pci_e1000_82545em_constants_and_wire_codecs() {
    assert_eq!(DEV_EM0_PATH, "/dev/em0");
    assert_eq!(KERN_PCI_E1000_82545EM_SUMMARY_OID, 280);
    assert_eq!(CTL_KERN_PCI_E1000_82545EM_SUMMARY, 280);
    assert_eq!((EM82545_BSD_VENDOR_ID, EM82545_BSD_DEVICE_ID), (0x8086, 0x100F));
    assert_eq!((EM82545_VENDOR_ID, EM82545_DEVICE_ID), (0x8086, 0x100F));
    assert_eq!((EM82545_VTD_DOMAIN_ID, EM82545_SECONDARY_BUS_DEFAULT), (40, 7));
    assert_eq!(EM82545_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x80, 0x86, 0x0F]);
    assert_eq!(
        (EM82545_SPEED_MBPS_DEFAULT, EM82545_BAR0_LEN_BYTES_DEFAULT, EM82545_DMA_IOVA_BASE_DEFAULT),
        (1000, 131_072, 0x5100_0000)
    );
    assert_eq!((EM82545_PROBE_OP_EEPROM_PHY, EM82545_PROBE_OP_TX_DMA_RING), (1, 2));
    assert_eq!((EM82545_INFO_WIRE_LEN, EM82545_DMA_PROBE_WIRE_LEN), (40, 32));
    assert_eq!((EM82545_IOC_GET_INFO, EM82545_IOC_DMA_PROBE), (0x4028_4501, 0xC020_4502));

    let info = Em82545InfoWire::new(
        0x8086,
        0x100F,
        40,
        7,
        1,
        [0x52, 0x54, 0x00, 0x80, 0x86, 0x0F],
        1000,
        131_072,
        0x5100_0000,
    );
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 40);
    assert_eq!(&info_raw[0..2], &0x8086u16.to_le_bytes());
    assert_eq!(&info_raw[2..4], &0x100Fu16.to_le_bytes());
    assert_eq!(&info_raw[4..6], &40u16.to_le_bytes());
    assert_eq!((info_raw[6], info_raw[7]), (7, 1));
    assert_eq!(&info_raw[8..14], &[0x52, 0x54, 0x00, 0x80, 0x86, 0x0F]);
    assert_eq!(&info_raw[14..16], &0u16.to_le_bytes());
    assert_eq!(&info_raw[16..20], &1000u32.to_le_bytes());
    assert_eq!(&info_raw[20..24], &0u32.to_le_bytes());
    assert_eq!(&info_raw[24..32], &131_072u64.to_le_bytes());
    assert_eq!(&info_raw[32..40], &0x5100_0000u64.to_le_bytes());
    assert_eq!(Em82545InfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        Em82545InfoWire::decode(&Em82545InfoWire::zeroed().encode()),
        Some(Em82545InfoWire::default())
    );
    assert_eq!(Em82545InfoWire::decode(&info_raw[..39]), None);
    assert_eq!(Em82545InfoWire::decode(&[]), None);

    let tag = 0x5258_4E55_454D_3000u64;
    let digest = 0x8086_100F_0141_0C20u64 ^ tag;
    let probe = Em82545DmaProbeWire::new(EM82545_PROBE_OP_TX_DMA_RING, 64, tag, 0, 9, digest);
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 32);
    assert_eq!(&probe_raw[0..4], &2u32.to_le_bytes());
    assert_eq!(&probe_raw[4..8], &64u32.to_le_bytes());
    assert_eq!(&probe_raw[8..16], &tag.to_le_bytes());
    assert_eq!(&probe_raw[16..20], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[20..24], &9u32.to_le_bytes());
    assert_eq!(&probe_raw[24..32], &digest.to_le_bytes());
    assert_eq!(Em82545DmaProbeWire::decode(&probe_raw), Some(probe));

    let req = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 0, 0xCAFE_BABE_100F_8086);
    assert_eq!(
        (req.op, req.frame_len, req.probe_tag, req.out_status, req.out_dma_ops_completed, req.out_digest_or_phy),
        (1, 0, 0xCAFE_BABE_100F_8086, 0, 0, 0)
    );
    assert_eq!(Em82545DmaProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(Em82545DmaProbeWire::decode(&probe_raw[..31]), None);
    assert_eq!(Em82545DmaProbeWire::decode(&[]), None);
}

#[test]
fn test_m199_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    let mut short_buf = [0u8; 39];
    assert_eq!(sub.ioctl(100, 501, EM82545_IOC_GET_INFO, &mut short_buf), Err(Errno::Einval));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().info_queries), (0, 0));

    let mut info_buf = [0u8; EM82545_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(100, 501, EM82545_IOC_GET_INFO, &mut info_buf), Ok(EM82545_INFO_WIRE_LEN));
    assert_eq!(
        Em82545InfoWire::decode(&info_buf).unwrap(),
        Em82545InfoWire::new(0x8086, 0x100F, 40, 7, 0, EM82545_DEFAULT_MAC, 1000, 131_072, 0x5100_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    let custom_mac = [0x52, 0x54, 0x00, 0x10, 0x0F, 0x40];
    sub.attach_pci_presence(true, 7, custom_mac, 1000, 262_144, 0x5110_0000, 40);
    assert!(sub.hw_attached());
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_GET_INFO, &mut info_buf), Ok(EM82545_INFO_WIRE_LEN));
    assert_eq!(
        Em82545InfoWire::decode(&info_buf).unwrap(),
        Em82545InfoWire::new(0x8086, 0x100F, 40, 7, 1, custom_mac, 1000, 262_144, 0x5110_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    sub.attach_pci_presence(false, 0, [0u8; 6], 0, 0, 0, 0);
    assert_eq!(
        sub.query_controller_info_raw(),
        Em82545InfoWire::new(0x8086, 0x100F, 40, 7, 0, EM82545_DEFAULT_MAC, 1000, 131_072, 0x5100_0000)
    );
}

#[test]
fn test_m199_03_dma_probe_eeprom_phy_and_tx_dma_ring_deterministic_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );
    assert_eq!(sub.dma_ops_completed(), 0);

    let tag1 = 0x1122_3344_5566_7788u64;
    let mut p1 = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 0, tag1).encode();
    assert_eq!(sub.ioctl(10, 0, EM82545_IOC_DMA_PROBE, &mut p1), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        Em82545DmaProbeWire::decode(&p1).unwrap(),
        Em82545DmaProbeWire::new(1, 0, tag1, 0, 1, 0x8086_100F_0141_0C20 ^ tag1)
    );

    let tag2 = 0x99AA_BBCC_DDEE_FF00u64;
    let mut p2 = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 1514, tag2).encode();
    assert_eq!(sub.ioctl(11, 0, EM82545_IOC_DMA_PROBE, &mut p2), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        Em82545DmaProbeWire::decode(&p2).unwrap(),
        Em82545DmaProbeWire::new(1, 1514, tag2, 0, 2, 0x8086_100F_0141_0C20 ^ tag2)
    );

    let tag3 = 0xDEAD_BEEF_CAFE_F00Du64;
    let mut p3 = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 64, tag3).encode();
    assert_eq!(sub.ioctl(12, 0, EM82545_IOC_DMA_PROBE, &mut p3), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        Em82545DmaProbeWire::decode(&p3).unwrap(),
        Em82545DmaProbeWire::new(2, 64, tag3, 0, 3, 0x8086_100F_0141_0C20 ^ tag3)
    );

    let tag4 = 0x0102_0304_0506_0708u64;
    let mut p4 = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 1514, tag4).encode();
    assert_eq!(sub.ioctl(13, 0, EM82545_IOC_DMA_PROBE, &mut p4), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        Em82545DmaProbeWire::decode(&p4).unwrap(),
        Em82545DmaProbeWire::new(2, 1514, tag4, 0, 4, 0x8086_100F_0141_0C20 ^ tag4)
    );

    assert_eq!(sub.dma_ops_completed(), 4);
    assert_eq!(sub.telemetry_snapshot().dma_probes, 4);
    assert_eq!(sub.last_probe_record(), (13, 2, 1514, tag4, 0, 4, 0x8086_100F_0141_0C20 ^ tag4));
}

#[test]
fn test_m199_04_dma_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 0, 0xABCD).encode();
    assert_eq!(sub.ioctl(500, 501, EM82545_IOC_DMA_PROBE, &mut req_buf), Err(Errno::Eperm));
    assert_eq!(
        sub.submit_dma_probe_raw(500, 1000, EM82545_PROBE_OP_TX_DMA_RING, 64, 0xABCD),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.ioctl_for_proc(None, EM82545_IOC_DMA_PROBE, &mut req_buf), Err(Errno::Eperm));

    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().dma_probes, 0);
    assert_eq!(sub.dma_ops_completed(), 0);
}

#[test]
fn test_m199_05_dma_probe_invalid_opcode_and_frame_len_einval_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    for bad_op in [0u32, 3u32, 0xFFFFu32, u32::MAX] {
        let mut buf = Em82545DmaProbeWire::new_req(bad_op, 64, 0x1234).encode();
        assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut buf), Err(Errno::Einval));
    }
    for bad_len in [1515u32, 2048u32, u32::MAX] {
        let mut buf =
            Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, bad_len, 0x1234).encode();
        assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut buf), Err(Errno::Einval));
    }
    for bad_len in [0u32, 1u32, 14u32, 63u32, 1515u32, 4096u32, u32::MAX] {
        let mut buf =
            Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, bad_len, 0x1234).encode();
        assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut buf), Err(Errno::Einval));
    }

    let mut tiny = [0u8; 31];
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut tiny), Err(Errno::Einval));
    let mut full = [0u8; 40];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().dma_probes), (seq_before, 0));
}

#[test]
fn test_m199_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_em82545_hw_info() -> Option<(u8, [u8; 6], u32, u64, u64)> {
        Some((7, [0x52, 0x54, 0x00, 0x82, 0x54, 0x5E], 1000, 131_072, 0x5100_8000))
    }

    fn mock_em82545_hw_probe(op: u32, frame_len: u32, probe_tag: u64) -> Option<(u32, u32, u64)> {
        match op {
            EM82545_PROBE_OP_EEPROM_PHY => Some((0, 41, 0x0141_0C20_0000_0000 ^ probe_tag)),
            EM82545_PROBE_OP_TX_DMA_RING => {
                Some((0, 42, probe_tag.wrapping_add(u64::from(frame_len))))
            }
            _ => None,
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(Some(mock_em82545_hw_info), Some(mock_em82545_hw_probe));
    assert!(has_hw_pci_e1000_82545em());

    GLOBAL_PCI_E1000_82545EM.reset_for_test();
    assert!(GLOBAL_PCI_E1000_82545EM.hw_attached());

    let mut info_buf = [0u8; EM82545_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_E1000_82545EM.ioctl(1, 0, EM82545_IOC_GET_INFO, &mut info_buf),
        Ok(EM82545_INFO_WIRE_LEN)
    );
    assert_eq!(
        Em82545InfoWire::decode(&info_buf).unwrap(),
        Em82545InfoWire::new(
            0x8086,
            0x100F,
            40,
            7,
            1,
            [0x52, 0x54, 0x00, 0x82, 0x54, 0x5E],
            1000,
            131_072,
            0x5100_8000,
        )
    );

    let mut probe_buf =
        Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 0x80, 0xAAAA_5555_0000_FF00)
            .encode();
    assert_eq!(
        GLOBAL_PCI_E1000_82545EM.ioctl(99, 0, EM82545_IOC_DMA_PROBE, &mut probe_buf),
        Ok(EM82545_DMA_PROBE_WIRE_LEN)
    );
    let res = Em82545DmaProbeWire::decode(&probe_buf).unwrap();
    assert_eq!((res.out_status, res.out_dma_ops_completed, res.out_digest_or_phy), (0, 42, 0xAAAA_5555_0000_FF80));
    assert_eq!(GLOBAL_PCI_E1000_82545EM.dma_ops_completed(), 42);
    assert_eq!(
        GLOBAL_PCI_E1000_82545EM.last_probe_record(),
        (99, 2, 0x80, 0xAAAA_5555_0000_FF00, 0, 42, 0xAAAA_5555_0000_FF80)
    );

    register_pci_e1000_82545em_hw_hooks(None, None);
    assert!(!has_hw_pci_e1000_82545em());
    GLOBAL_PCI_E1000_82545EM.reset_for_test();
    assert!(!GLOBAL_PCI_E1000_82545EM.hw_attached());
    assert_eq!(GLOBAL_PCI_E1000_82545EM.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_E1000_82545EM.telemetry_snapshot().dma_probes, 0);
    assert_eq!(GLOBAL_PCI_E1000_82545EM.dma_ops_completed(), 0);
}

#[test]
fn test_m199_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "EM0 8086:100f hw_pci=1 vtd_domain=40 pci_bus=7 iova=0x51000000 bar0_len=131072 speed_mbps=1000 mac=52:54:00:80:86:0f info_queries=0 dma_probes=0\n"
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

    let mut head = [0u8; 3];
    assert_eq!(sub.read_at(0, &mut head), Ok(3));
    assert_eq!(&head, b"EM0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m199_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=0 dma_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; EM82545_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_GET_INFO, &mut info_buf), Ok(EM82545_INFO_WIRE_LEN));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 64, 0x1357_9BDF_2468_ACE0)
            .encode();
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut probe_buf), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=1 dma_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=0 dma_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m199_09_bsd_process_va_ioctl_dev_em0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::default();
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19901, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(19902, 501, Arc::clone(&vfs), false);

    let tag0 = 0x0102_0304_0506_0708u64;
    let mut probe_buf = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 0, tag0).encode();
    assert_eq!(sub.ioctl_for_proc(Some(&user_proc), EM82545_IOC_DMA_PROBE, &mut probe_buf), Err(Errno::Eperm));
    assert_eq!(sub.ioctl_for_proc(Some(&root_proc), EM82545_IOC_DMA_PROBE, &mut probe_buf), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    assert_eq!(
        Em82545DmaProbeWire::decode(&probe_buf).unwrap().out_digest_or_phy,
        0x8086_100F_0141_0C20 ^ tag0
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F40_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F40_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [EM82545_IOC_GET_INFO, EM82545_IOC_DMA_PROBE] {
        assert_eq!(sub.ioctl_dev_em0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_em0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_em0(EM82545_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc.task.vm.lock().read_user_bytes(root_va, EM82545_INFO_WIRE_LEN).unwrap();
    assert_eq!(
        Em82545InfoWire::decode(&raw_info).unwrap(),
        Em82545InfoWire::new(0x8086, 0x100F, 40, 7, 1, EM82545_DEFAULT_MAC, 1000, 131_072, 0x5100_0000)
    );

    let tag1 = 0xCAFE_F00D_BAAD_BEEFu64;
    let req = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 128, tag1).encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_em0(EM82545_IOC_DMA_PROBE, user_va + 0x40, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_em(EM82545_IOC_DMA_PROBE, root_va + 0x40, &root_proc), Ok(0));
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, EM82545_DMA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        Em82545DmaProbeWire::decode(&raw_probe),
        Some(Em82545DmaProbeWire::new(2, 128, tag1, 0, 2, 0x8086_100F_0141_0C20 ^ tag1))
    );

    let req2 = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 64, 0x8877_6655_4433_2211).encode();
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &req2).unwrap();
    assert_eq!(sub.ioctl_dev_e1000_82545em(EM82545_IOC_DMA_PROBE, root_va + 0x80, &root_proc), Ok(0));
}

#[test]
fn test_m199_10_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = Arc::new(PciE100082545emSubsystem::new());
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_nic_info_raw();
                let op = if step % 2 == 0 {
                    EM82545_PROBE_OP_EEPROM_PHY
                } else {
                    EM82545_PROBE_OP_TX_DMA_RING
                };
                let frame_len = 64 + step;
                let tag = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned.submit_dma_probe_raw(19900 + tid, 0, op, frame_len, tag).unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!((snap.vtd_domain, snap.pci_bus, snap.speed_mbps), (40, 7, 1000));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.dma_probes), (64, 64));
    assert_eq!(sub.dma_ops_completed(), 64);
}
