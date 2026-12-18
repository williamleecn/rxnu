#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — External Host Integration Tests (Part 1: `01..06`) for
//! BSD `/dev/fxp0` (`PciI82559cSubsystem`), Intel `82559C` Fast Ethernet (`8086:1229`) Wire
//! Codecs, Presence Attach, Deterministic PORT Self-Test / Loopback TX, and Hardware Hook Bridge.

use std::sync::Mutex;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_i82559c::*;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m189_01_pci_i82559c_constants_and_wire_codecs() {
    assert_eq!(DEV_FXP0_PATH, "/dev/fxp0");
    assert_eq!(KERN_PCI_I82559C_SUMMARY_OID, 270);
    assert_eq!(CTL_KERN_PCI_I82559C_SUMMARY, 270);
    assert_eq!((FXP_BSD_VENDOR_ID, FXP_BSD_DEVICE_ID), (0x8086, 0x1229));
    assert_eq!((FXP_VENDOR_ID, FXP_DEVICE_ID), (0x8086, 0x1229));
    assert_eq!((FXP_VTD_DOMAIN_ID, FXP_SECONDARY_BUS_DEFAULT), (38, 5));
    assert_eq!(FXP_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x80, 0x86, 0x29]);
    assert_eq!(
        (
            FXP_LINK_SPEED_MBPS_DEFAULT,
            FXP_BAR0_LEN_BYTES_DEFAULT,
            FXP_DMA_IOVA_BASE_DEFAULT,
        ),
        (100, 4096, 0x4F00_0000)
    );
    assert_eq!(
        (FXP_PROBE_OP_SELFTEST_CU_DUMP, FXP_PROBE_OP_LOOPBACK_TX),
        (1, 2)
    );
    assert_eq!((FXP_INFO_WIRE_LEN, FXP_DMA_PROBE_WIRE_LEN), (32, 32));
    assert_eq!(
        (FXP_IOC_GET_INFO, FXP_IOC_DMA_PROBE),
        (0x4020_4601, 0xC020_4602)
    );

    let info = I82559cInfoWire::new(
        0x8086,
        0x1229,
        38,
        5,
        1,
        [0x52, 0x54, 0x00, 0x80, 0x86, 0x29],
        100,
        4096,
        0x4F00_0000,
    );
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 32);
    assert_eq!(&info_raw[0..2], &0x8086u16.to_le_bytes());
    assert_eq!(&info_raw[2..4], &0x1229u16.to_le_bytes());
    assert_eq!(&info_raw[4..6], &38u16.to_le_bytes());
    assert_eq!((info_raw[6], info_raw[7]), (5, 1));
    assert_eq!(&info_raw[8..14], &[0x52, 0x54, 0x00, 0x80, 0x86, 0x29]);
    assert_eq!(&info_raw[14..16], &100u16.to_le_bytes());
    assert_eq!(&info_raw[16..24], &4096u64.to_le_bytes());
    assert_eq!(&info_raw[24..32], &0x4F00_0000u64.to_le_bytes());
    assert_eq!(I82559cInfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        I82559cInfoWire::decode(&I82559cInfoWire::zeroed().encode()),
        Some(I82559cInfoWire::default())
    );
    assert_eq!(I82559cInfoWire::decode(&info_raw[..31]), None);
    assert_eq!(I82559cInfoWire::decode(&[]), None);

    let probe = I82559cDmaProbeWire::new(
        FXP_PROBE_OP_LOOPBACK_TX,
        64,
        0x5258_4E55_4658_5030,
        0,
        11,
        0x5258_4E55_4658_5030,
    );
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 32);
    assert_eq!(&probe_raw[0..4], &2u32.to_le_bytes());
    assert_eq!(&probe_raw[4..8], &64u32.to_le_bytes());
    assert_eq!(&probe_raw[8..16], &0x5258_4E55_4658_5030u64.to_le_bytes());
    assert_eq!(&probe_raw[16..20], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[20..24], &11u32.to_le_bytes());
    assert_eq!(&probe_raw[24..32], &0x5258_4E55_4658_5030u64.to_le_bytes());
    assert_eq!(I82559cDmaProbeWire::decode(&probe_raw), Some(probe));

    let req =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 24, 0xCAFE_BABE_1229_8086);
    assert_eq!(
        (
            req.op,
            req.payload_len,
            req.probe_cookie,
            req.out_selftest_status,
            req.out_cu_cmds_completed,
            req.out_echo_cookie,
        ),
        (1, 24, 0xCAFE_BABE_1229_8086, 0, 0, 0)
    );
    assert_eq!(I82559cDmaProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(I82559cDmaProbeWire::decode(&probe_raw[..31]), None);
    assert_eq!(I82559cDmaProbeWire::decode(&[]), None);
}

#[test]
fn test_m189_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    // Undersized buffer returns Einval without incrementing info_queries or SeqLock.
    let mut short_buf = [0u8; 31];
    assert_eq!(
        sub.ioctl(100, 501, FXP_IOC_GET_INFO, &mut short_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        (
            sub.telemetry_sequence(),
            sub.telemetry_snapshot().info_queries
        ),
        (0, 0)
    );

    // Unprivileged caller (euid 501) can query FXP_IOC_GET_INFO cleanly.
    let mut info_buf = [0u8; FXP_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(100, 501, FXP_IOC_GET_INFO, &mut info_buf),
        Ok(FXP_INFO_WIRE_LEN)
    );
    assert_eq!(
        I82559cInfoWire::decode(&info_buf).unwrap(),
        I82559cInfoWire::new(
            0x8086,
            0x1229,
            38,
            5,
            0,
            FXP_DEFAULT_MAC,
            100,
            4096,
            0x4F00_0000,
        )
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Attach live PCIe secondary bus presence behind 00:1e.4 rp5 and verify GET_INFO updates.
    let custom_mac = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
    sub.attach_pci_presence(true, 6, custom_mac, 100, 8192, 0x4F10_0000, 38);
    assert!(sub.hw_attached());
    assert_eq!(
        sub.ioctl(1, 0, FXP_IOC_GET_INFO, &mut info_buf),
        Ok(FXP_INFO_WIRE_LEN)
    );
    assert_eq!(
        I82559cInfoWire::decode(&info_buf).unwrap(),
        I82559cInfoWire::new(0x8086, 0x1229, 38, 6, 1, custom_mac, 100, 8192, 0x4F10_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    // Zero capability fields fall back cleanly to canonical Stage M189 defaults.
    sub.attach_pci_presence(false, 0, [0u8; 6], 0, 0, 0, 0);
    assert_eq!(
        sub.query_controller_info_raw(),
        I82559cInfoWire::new(
            0x8086,
            0x1229,
            38,
            5,
            0,
            FXP_DEFAULT_MAC,
            100,
            4096,
            0x4F00_0000,
        )
    );
}

#[test]
fn test_m189_03_dma_probe_selftest_cu_dump_and_loopback_tx_deterministic_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    sub.attach_pci_presence(
        true,
        FXP_SECONDARY_BUS_DEFAULT,
        FXP_DEFAULT_MAC,
        FXP_LINK_SPEED_MBPS_DEFAULT,
        FXP_BAR0_LEN_BYTES_DEFAULT,
        FXP_DMA_IOVA_BASE_DEFAULT,
        FXP_VTD_DOMAIN_ID,
    );
    assert_eq!(sub.cu_cmds_completed(), 0);

    // 1. SELFTEST_CU_DUMP (op = 1) with payload_len = 0 and payload_len = 1500.
    let cookie1 = 0x1122_3344_5566_7788u64;
    let mut p1 = I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 0, cookie1).encode();
    assert_eq!(
        sub.ioctl(10, 0, FXP_IOC_DMA_PROBE, &mut p1),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        I82559cDmaProbeWire::decode(&p1).unwrap(),
        I82559cDmaProbeWire::new(1, 0, cookie1, 0, 1, cookie1)
    );

    let cookie2 = 0x99AA_BBCC_DDEE_FF00u64;
    let mut p2 =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 1500, cookie2).encode();
    assert_eq!(
        sub.ioctl(11, 0, FXP_IOC_DMA_PROBE, &mut p2),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        I82559cDmaProbeWire::decode(&p2).unwrap(),
        I82559cDmaProbeWire::new(1, 1500, cookie2, 0, 2, cookie2)
    );

    // 2. LOOPBACK_TX (op = 2) at minimum 14B Ethernet header and maximum 1500B payload bounds.
    let cookie3 = 0xDEAD_BEEF_CAFE_F00Du64;
    let mut p3 = I82559cDmaProbeWire::new_req(FXP_PROBE_OP_LOOPBACK_TX, 14, cookie3).encode();
    assert_eq!(
        sub.ioctl(12, 0, FXP_IOC_DMA_PROBE, &mut p3),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        I82559cDmaProbeWire::decode(&p3).unwrap(),
        I82559cDmaProbeWire::new(2, 14, cookie3, 0, 3, cookie3)
    );

    let cookie4 = 0x0102_0304_0506_0708u64;
    let mut p4 = I82559cDmaProbeWire::new_req(FXP_PROBE_OP_LOOPBACK_TX, 1500, cookie4).encode();
    assert_eq!(
        sub.ioctl(13, 0, FXP_IOC_DMA_PROBE, &mut p4),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        I82559cDmaProbeWire::decode(&p4).unwrap(),
        I82559cDmaProbeWire::new(2, 1500, cookie4, 0, 4, cookie4)
    );

    assert_eq!(sub.cu_cmds_completed(), 4);
    assert_eq!(sub.telemetry_snapshot().dma_probes, 4);
    assert_eq!(
        sub.last_probe_record(),
        (13, 2, 1500, cookie4, 0, 4, cookie4)
    );
}

#[test]
fn test_m189_04_dma_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 64, 0xABCD).encode();
    assert_eq!(
        sub.ioctl(500, 501, FXP_IOC_DMA_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.submit_dma_probe_raw(500, 1000, FXP_PROBE_OP_LOOPBACK_TX, 64, 0xABCD),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(None, FXP_IOC_DMA_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );

    // Failed Eperm attempts must never increment dma_probes, cu_cmds_completed, or SeqLock.
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().dma_probes, 0);
    assert_eq!(sub.cu_cmds_completed(), 0);
}

#[test]
fn test_m189_05_dma_probe_invalid_opcode_and_payload_len_einval_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    // 1. Invalid op not in {1, 2} -> Einval
    for bad_op in [0u32, 3u32, 0xFFFFu32, u32::MAX] {
        let mut buf = I82559cDmaProbeWire::new_req(bad_op, 64, 0x1234).encode();
        assert_eq!(
            sub.ioctl(1, 0, FXP_IOC_DMA_PROBE, &mut buf),
            Err(Errno::Einval)
        );
    }

    // 2. SELFTEST_CU_DUMP (op = 1) with payload_len > 1500 -> Einval
    for bad_len in [1501u32, 2048u32, u32::MAX] {
        let mut buf =
            I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, bad_len, 0x1234).encode();
        assert_eq!(
            sub.ioctl(1, 0, FXP_IOC_DMA_PROBE, &mut buf),
            Err(Errno::Einval)
        );
    }

    // 3. LOOPBACK_TX (op = 2) with payload_len < 14 or > 1500 -> Einval
    for bad_len in [0u32, 1u32, 13u32, 1501u32, 4096u32, u32::MAX] {
        let mut buf =
            I82559cDmaProbeWire::new_req(FXP_PROBE_OP_LOOPBACK_TX, bad_len, 0x1234).encode();
        assert_eq!(
            sub.ioctl(1, 0, FXP_IOC_DMA_PROBE, &mut buf),
            Err(Errno::Einval)
        );
    }

    // 4. Undersized ioctl buffer -> Einval; unknown command -> Enotty
    let mut tiny = [0u8; 31];
    assert_eq!(
        sub.ioctl(1, 0, FXP_IOC_DMA_PROBE, &mut tiny),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 32];
    assert_eq!(
        sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full),
        Err(Errno::Enotty)
    );
    assert_eq!(
        (
            sub.telemetry_sequence(),
            sub.telemetry_snapshot().dma_probes
        ),
        (seq_before, 0)
    );
}

#[test]
fn test_m189_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_fxp_hw_info() -> Option<(u8, [u8; 6], u16, u64, u64)> {
        Some((7, [0x52, 0x54, 0x00, 0x12, 0x29, 0x38], 100, 4096, 0x4F00_8000))
    }

    fn mock_fxp_hw_probe(op: u32, payload_len: u32, cookie: u64) -> Option<(u32, u32, u64)> {
        match op {
            FXP_PROBE_OP_SELFTEST_CU_DUMP => Some((0, 23, cookie ^ u64::from(payload_len))),
            FXP_PROBE_OP_LOOPBACK_TX => Some((0, 24, cookie.wrapping_add(u64::from(payload_len)))),
            _ => None,
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(Some(mock_fxp_hw_info), Some(mock_fxp_hw_probe));
    assert!(has_hw_pci_i82559c());

    GLOBAL_PCI_I82559C.reset_for_test();
    assert!(GLOBAL_PCI_I82559C.hw_attached());

    let mut info_buf = [0u8; FXP_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_I82559C.ioctl(1, 0, FXP_IOC_GET_INFO, &mut info_buf),
        Ok(FXP_INFO_WIRE_LEN)
    );
    assert_eq!(
        I82559cInfoWire::decode(&info_buf).unwrap(),
        I82559cInfoWire::new(
            0x8086,
            0x1229,
            38,
            7,
            1,
            [0x52, 0x54, 0x00, 0x12, 0x29, 0x38],
            100,
            4096,
            0x4F00_8000,
        )
    );

    let mut probe_buf =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 0x40, 0xAAAA_5555_0000_FF00)
            .encode();
    assert_eq!(
        GLOBAL_PCI_I82559C.ioctl(89, 0, FXP_IOC_DMA_PROBE, &mut probe_buf),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    let probe_res = I82559cDmaProbeWire::decode(&probe_buf).unwrap();
    assert_eq!(
        (
            probe_res.out_selftest_status,
            probe_res.out_cu_cmds_completed,
            probe_res.out_echo_cookie,
        ),
        (0, 23, 0xAAAA_5555_0000_FF40)
    );
    assert_eq!(GLOBAL_PCI_I82559C.cu_cmds_completed(), 23);
    assert_eq!(
        GLOBAL_PCI_I82559C.last_probe_record(),
        (
            89,
            1,
            0x40,
            0xAAAA_5555_0000_FF00,
            0,
            23,
            0xAAAA_5555_0000_FF40
        )
    );

    register_pci_i82559c_hw_hooks(None, None);
    assert!(!has_hw_pci_i82559c());
    GLOBAL_PCI_I82559C.reset_for_test();
    assert!(!GLOBAL_PCI_I82559C.hw_attached());
    assert_eq!(GLOBAL_PCI_I82559C.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_I82559C.telemetry_snapshot().dma_probes, 0);
    assert_eq!(GLOBAL_PCI_I82559C.cu_cmds_completed(), 0);
}
