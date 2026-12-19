#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — External Host Integration Tests (Part 1: `01..05`) for
//! BSD `/dev/cxl0` (`PciCxlType3Subsystem`), Intel CXL Type-3 Memory Expander (`8086:0d93`),
//! `CxlType3InfoWire` (`32B`) & `CxlMailboxProbeWire` (`24B`) Codecs, Fallback Probes, and Guards.

use std::sync::Mutex;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_cxl_type3::*;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m174_01_pci_cxl_type3_constants_and_wire_codecs() {
    assert_eq!(DEV_CXL0_PATH, "/dev/cxl0");
    assert_eq!(KERN_PCI_CXL_TYPE3_SUMMARY_OID, 255);
    assert_eq!(CTL_KERN_PCI_CXL_TYPE3_SUMMARY, 255);
    assert_eq!((CXL3_BSD_VENDOR_ID, CXL3_BSD_DEVICE_ID), (0x8086, 0x0D93));
    assert_eq!((CXL3_VTD_DOMAIN_ID, CXL3_SECONDARY_BUS_DEFAULT), (35, 2));
    assert_eq!(
        (CXL3_TOTAL_MEM_MB_DEFAULT, CXL3_TOTAL_MEM_BYTES_DEFAULT, CXL3_LSA_SIZE_KB_DEFAULT),
        (256, 268_435_456, 256)
    );
    assert_eq!(
        (CXL3_SERIAL_DEFAULT, CXL3_DMA_IOVA_BASE_DEFAULT),
        (0x5258_4E55_0000_0035, 0x4C00_0000)
    );
    assert_eq!(
        (CXL_MBOX_OP_IDENTIFY_MEMDEV, CXL_MBOX_OP_GET_HEALTH_INFO),
        (0x4000, 0x4200)
    );
    assert_eq!(
        (CXL_MBOX_RET_SUCCESS, CXL_IDENTIFY_PAYLOAD_LEN, CXL_MBOX_MAX_PAYLOAD_IN_LEN),
        (0, 67, 2048)
    );
    assert_eq!((CXL3_INFO_WIRE_LEN, CXL3_MBOX_PROBE_WIRE_LEN), (32, 24));
    assert_eq!(
        (CXL3_IOC_GET_INFO, CXL3_IOC_MBOX_PROBE),
        (0x4020_5801, 0xC018_5802)
    );

    let info = CxlType3InfoWire::new(
        0x8086,
        0x0D93,
        35,
        2,
        1,
        256,
        256,
        0x5258_4E55_0000_0035,
        0x4C00_0000,
    );
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 32);
    assert_eq!(&info_raw[0..2], &0x8086u16.to_le_bytes());
    assert_eq!(&info_raw[2..4], &0x0D93u16.to_le_bytes());
    assert_eq!(&info_raw[4..6], &35u16.to_le_bytes());
    assert_eq!((info_raw[6], info_raw[7]), (2, 1));
    assert_eq!(&info_raw[8..12], &256u32.to_le_bytes());
    assert_eq!(&info_raw[12..16], &256u32.to_le_bytes());
    assert_eq!(&info_raw[16..24], &0x5258_4E55_0000_0035u64.to_le_bytes());
    assert_eq!(&info_raw[24..32], &0x4C00_0000u64.to_le_bytes());
    assert_eq!(CxlType3InfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        CxlType3InfoWire::decode(&CxlType3InfoWire::zeroed().encode()),
        Some(CxlType3InfoWire::default())
    );
    assert_eq!(CxlType3InfoWire::decode(&info_raw[..31]), None);
    assert_eq!(CxlType3InfoWire::decode(&[]), None);

    let probe = CxlMailboxProbeWire::new(
        CXL_MBOX_OP_IDENTIFY_MEMDEV,
        0,
        0xA5A5_0001,
        CXL_MBOX_RET_SUCCESS,
        CXL_IDENTIFY_PAYLOAD_LEN,
        CXL3_TOTAL_MEM_BYTES_DEFAULT,
    );
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 24);
    assert_eq!(&probe_raw[0..2], &0x4000u16.to_le_bytes());
    assert_eq!(&probe_raw[2..4], &0u16.to_le_bytes());
    assert_eq!(&probe_raw[4..8], &0xA5A5_0001u32.to_le_bytes());
    assert_eq!(&probe_raw[8..12], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[12..16], &67u32.to_le_bytes());
    assert_eq!(&probe_raw[16..24], &268_435_456u64.to_le_bytes());
    assert_eq!(CxlMailboxProbeWire::decode(&probe_raw), Some(probe));

    let req = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_GET_HEALTH_INFO, 16, 7);
    assert_eq!(
        (req.opcode, req.payload_in_len, req.flags, req.out_ret_code, req.out_payload_len, req.out_mem_capacity_bytes),
        (0x4200, 16, 7, 0, 0, 0)
    );
    assert_eq!(CxlMailboxProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(CxlMailboxProbeWire::decode(&probe_raw[..23]), None);
    assert_eq!(CxlMailboxProbeWire::decode(&[]), None);
}

#[test]
fn test_m174_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    let mut short_buf = [0u8; 31];
    assert_eq!(
        sub.ioctl(100, 501, CXL3_IOC_GET_INFO, &mut short_buf),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().info_queries, 0);

    let mut info_buf = [0u8; CXL3_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(100, 501, CXL3_IOC_GET_INFO, &mut info_buf),
        Ok(CXL3_INFO_WIRE_LEN)
    );
    assert_eq!(
        CxlType3InfoWire::decode(&info_buf).unwrap(),
        CxlType3InfoWire::new(0x8086, 0x0D93, 35, 2, 0, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    sub.attach_pci_presence(true, 3, 512, 1024, 0x5258_4E55_CAFE_0035, 0x4C10_0000, 35);
    assert!(sub.hw_attached());
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_GET_INFO, &mut info_buf),
        Ok(CXL3_INFO_WIRE_LEN)
    );
    assert_eq!(
        CxlType3InfoWire::decode(&info_buf).unwrap(),
        CxlType3InfoWire::new(0x8086, 0x0D93, 35, 3, 1, 512, 1024, 0x5258_4E55_CAFE_0035, 0x4C10_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    sub.attach_pci_presence(false, 0, 0, 0, 0, 0, 0);
    assert_eq!(
        sub.query_device_info_raw(),
        CxlType3InfoWire::new(0x8086, 0x0D93, 35, 2, 0, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000)
    );
}

#[test]
fn test_m174_03_mbox_probe_round_trip_deterministic_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    sub.attach_pci_presence(true, 2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000, 35);

    let mut buf = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0x11).encode();
    assert_eq!(
        sub.ioctl(42, 0, CXL3_IOC_MBOX_PROBE, &mut buf),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    assert_eq!(
        CxlMailboxProbeWire::decode(&buf).unwrap(),
        CxlMailboxProbeWire::new(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0x11, 0, 67, 268_435_456)
    );
    assert_eq!(
        sub.last_probe_record(),
        (42, CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0, 67, 268_435_456)
    );
    assert_eq!(sub.last_probe_flags(), 0x11);

    let mut health_buf =
        CxlMailboxProbeWire::new_req(CXL_MBOX_OP_GET_HEALTH_INFO, 32, 0x22).encode();
    assert_eq!(
        sub.ioctl(77, 0, CXL3_IOC_MBOX_PROBE, &mut health_buf),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    let out_health = CxlMailboxProbeWire::decode(&health_buf).unwrap();
    assert_eq!(
        (out_health.out_ret_code, out_health.out_payload_len, out_health.out_mem_capacity_bytes),
        (0, 67, 268_435_456)
    );
    assert_eq!(sub.telemetry_snapshot().mbox_probes, 2);
}

#[test]
fn test_m174_04_mbox_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0).encode();
    assert_eq!(
        sub.ioctl(500, 501, CXL3_IOC_MBOX_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.submit_mbox_probe_raw(500, 1000, CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(None, CXL3_IOC_MBOX_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );

    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().mbox_probes, 0);
}

#[test]
fn test_m174_05_mbox_probe_invalid_opcode_payload_len_and_unknown_cmd_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut bad_op = CxlMailboxProbeWire::new_req(0, 0, 0).encode();
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut bad_op),
        Err(Errno::Einval)
    );

    for bad_len in [2049u16, 4096u16, u16::MAX] {
        let mut bad_payload =
            CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, bad_len, 0).encode();
        assert_eq!(
            sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut bad_payload),
            Err(Errno::Einval)
        );
    }

    let mut tiny = [0u8; 23];
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut tiny),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 32];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!(sub.telemetry_sequence(), seq_before);

    let mut min_ok = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0).encode();
    let mut max_ok = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_GET_HEALTH_INFO, 2048, 0).encode();
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut min_ok),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut max_ok),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    assert_eq!(sub.telemetry_snapshot().mbox_probes, 2);
}
