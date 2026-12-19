#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — External Host Integration Tests (Part 1: `01..06`) for
//! BSD `/dev/fxp0` (`PciI82559cSubsystem`), Intel `82559C` Fast Ethernet (`8086:1229`) Wire
//! Codecs, Presence Attach, Deterministic PORT Self-Test / Loopback TX, and Hardware Hook Bridge.
// Phase LXV (< 400L modularity split — part 1).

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
