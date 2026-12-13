//! Stage M174 (`v33.4.0`, Phase XXXV) — External Host Integration Tests for BSD `/dev/cxl0`
//! (`PciCxlType3Subsystem`), Intel CXL Type-3 Memory Expander (`cxl-type3`, `8086:0d93`,
//! Secondary PCIe Bus `02:00.0` behind `00:1e.1` `pcie-root-port` `rp2`, Intel VT-d Domain `35`,
//! `IOVA = 0x4C00_0000`) Presence Attach, `CxlType3InfoWire` (`32B`) & `CxlMailboxProbeWire`
//! (`24B`) Codecs, Superuser `Eperm` & Invalid Opcode/PayloadLen `Einval` Guards, Hardware Hook
//! Bridge Invocation, Status Snapshot Reads, `/dev/cxl0` `ioctl`s, Monotonic Even-Parity `SeqLock`
//! Telemetry, and `sysctl [1, 255]` (`kern.pci_cxl_type3_summary`).

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_cxl_type3::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

    // Undersized buffer returns Einval without incrementing info_queries or SeqLock.
    let mut short_buf = [0u8; 31];
    assert_eq!(
        sub.ioctl(100, 501, CXL3_IOC_GET_INFO, &mut short_buf),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().info_queries, 0);

    // Offline default GET_INFO succeeds even for unprivileged caller (euid 501).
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

    // Attach live PCIe secondary bus presence behind 00:1e.1 rp2 and verify GET_INFO updates.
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

    // Zero capability fields fall back cleanly to canonical Stage M174 defaults.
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

    // IDENTIFY_MEMDEV (0x4000) deterministic fallback returns (0, 67, 268_435_456).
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

    // GET_HEALTH_INFO (0x4200) also succeeds with deterministic fallback when no hook is present.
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
    // `ioctl_for_proc(None, ...)` treats missing process credentials as unprivileged.
    assert_eq!(
        sub.ioctl_for_proc(None, CXL3_IOC_MBOX_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );

    // Failed Eperm attempts must never increment mbox_probes or mutate SeqLock.
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().mbox_probes, 0);
}

#[test]
fn test_m174_05_mbox_probe_invalid_opcode_payload_len_and_unknown_cmd_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    let seq_before = sub.telemetry_sequence();

    // 1. Invalid opcode == 0 -> Einval
    let mut bad_op = CxlMailboxProbeWire::new_req(0, 0, 0).encode();
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut bad_op),
        Err(Errno::Einval)
    );

    // 2. Invalid payload_in_len > 2048 -> Einval
    for bad_len in [2049u16, 4096u16, u16::MAX] {
        let mut bad_payload =
            CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, bad_len, 0).encode();
        assert_eq!(
            sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut bad_payload),
            Err(Errno::Einval)
        );
    }

    // 3. Undersized ioctl buffer -> Einval; unknown command -> Enotty
    let mut tiny = [0u8; 23];
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut tiny),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 32];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!(sub.telemetry_sequence(), seq_before);

    // Boundary payload_in_len == 0 and payload_in_len == 2048 succeed for root.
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

#[test]
fn test_m174_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_cxl3_hw_info() -> Option<(u8, u32, u32, u64, u64)> {
        Some((4, 1024, 512, 0x5258_4E55_1234_0035, 0x4C00_8000))
    }

    fn mock_cxl3_hw_probe(opcode: u16, payload_in_len: u16) -> Option<(u32, u32, u64)> {
        match opcode {
            CXL_MBOX_OP_IDENTIFY_MEMDEV => Some((0, 67, 1_073_741_824)),
            CXL_MBOX_OP_GET_HEALTH_INFO => Some((0, 18 + u32::from(payload_in_len), 1_073_741_824)),
            _ => Some((0x0002, 0, 0)),
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(Some(mock_cxl3_hw_info), Some(mock_cxl3_hw_probe));
    assert!(has_hw_pci_cxl_type3());

    GLOBAL_PCI_CXL_TYPE3.reset_for_test();
    assert!(GLOBAL_PCI_CXL_TYPE3.hw_attached());

    let mut info_buf = [0u8; CXL3_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_CXL_TYPE3.ioctl(1, 0, CXL3_IOC_GET_INFO, &mut info_buf),
        Ok(CXL3_INFO_WIRE_LEN)
    );
    assert_eq!(
        CxlType3InfoWire::decode(&info_buf).unwrap(),
        CxlType3InfoWire::new(0x8086, 0x0D93, 35, 4, 1, 1024, 512, 0x5258_4E55_1234_0035, 0x4C00_8000)
    );

    let mut id_probe = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0).encode();
    assert_eq!(
        GLOBAL_PCI_CXL_TYPE3.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut id_probe),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    let id_res = CxlMailboxProbeWire::decode(&id_probe).unwrap();
    assert_eq!(
        (id_res.out_ret_code, id_res.out_payload_len, id_res.out_mem_capacity_bytes),
        (0, 67, 1_073_741_824)
    );

    let mut health_probe =
        CxlMailboxProbeWire::new_req(CXL_MBOX_OP_GET_HEALTH_INFO, 4, 0).encode();
    assert_eq!(
        GLOBAL_PCI_CXL_TYPE3.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut health_probe),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    let health_res = CxlMailboxProbeWire::decode(&health_probe).unwrap();
    assert_eq!(
        (health_res.out_ret_code, health_res.out_payload_len, health_res.out_mem_capacity_bytes),
        (0, 22, 1_073_741_824)
    );

    // Unregister hooks and reset GLOBAL_PCI_CXL_TYPE3 cleanly for subsequent tests.
    register_pci_cxl_type3_hw_hooks(None, None);
    assert!(!has_hw_pci_cxl_type3());
    GLOBAL_PCI_CXL_TYPE3.reset_for_test();
    assert!(!GLOBAL_PCI_CXL_TYPE3.hw_attached());
    assert_eq!(GLOBAL_PCI_CXL_TYPE3.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_CXL_TYPE3.telemetry_snapshot().mbox_probes, 0);
}

#[test]
fn test_m174_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    sub.attach_pci_presence(true, 2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000, 35);

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert!(expected.starts_with(
        "CXL3 8086:0d93 hw_pci=1 vtd_domain=35 pci_bus=2 iova=0x4c000000 mem_mb=256 lsa_kb=256 serial=0x52584e5500000035 info_queries=0 mbox_probes=0\n"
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

    let mut head = [0u8; 4];
    assert_eq!(sub.read_at(0, &mut head), Ok(4));
    assert_eq!(&head, b"CXL3");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m174_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=35 pci_bus=2 mem_mb=256 lsa_kb=256 info_queries=0 mbox_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(true, 2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000, 35);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; CXL3_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_GET_INFO, &mut info_buf),
        Ok(CXL3_INFO_WIRE_LEN)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 0).encode();
    assert_eq!(
        sub.ioctl(1, 0, CXL3_IOC_MBOX_PROBE, &mut probe_buf),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=35 pci_bus=2 mem_mb=256 lsa_kb=256 info_queries=1 mbox_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    // reset_for_test clears counters while advancing SeqLock monotonically (+2 -> 8).
    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=35 pci_bus=2 mem_mb=256 lsa_kb=256 info_queries=0 mbox_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m174_09_bsd_process_ioctl_for_proc_and_va_ioctl_dev_cxl0() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_cxl_type3_hw_hooks(None, None);

    let sub = PciCxlType3Subsystem::default();
    sub.attach_pci_presence(true, 2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000, 35);

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(17401, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(17402, 501, Arc::clone(&vfs), false);

    // Buffer-based ioctl_for_proc checks root vs unprivileged BsdProcess.
    let mut probe_buf = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0, 3).encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), CXL3_IOC_MBOX_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), CXL3_IOC_MBOX_PROBE, &mut probe_buf),
        Ok(CXL3_MBOX_PROBE_WIRE_LEN)
    );
    assert_eq!(CxlMailboxProbeWire::decode(&probe_buf).unwrap().out_payload_len, 67);

    // Virtual-address ioctl_dev_cxl0 checks null pointer Efault, user Eperm, and root round-trip.
    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [CXL3_IOC_GET_INFO, CXL3_IOC_MBOX_PROBE] {
        assert_eq!(sub.ioctl_dev_cxl0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_cxl0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_cxl0(CXL3_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc.task.vm.lock().read_user_bytes(root_va, CXL3_INFO_WIRE_LEN).unwrap();
    assert_eq!(
        CxlType3InfoWire::decode(&raw_info).unwrap(),
        CxlType3InfoWire::new(0x8086, 0x0D93, 35, 2, 1, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000)
    );

    let req = CxlMailboxProbeWire::new_req(CXL_MBOX_OP_GET_HEALTH_INFO, 0, 9).encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_cxl0(CXL3_IOC_MBOX_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_cxl(CXL3_IOC_MBOX_PROBE, root_va + 0x40, &root_proc),
        Ok(0)
    );
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, CXL3_MBOX_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        CxlMailboxProbeWire::decode(&raw_probe),
        Some(CxlMailboxProbeWire::new(
            CXL_MBOX_OP_GET_HEALTH_INFO,
            0,
            9,
            CXL_MBOX_RET_SUCCESS,
            CXL_IDENTIFY_PAYLOAD_LEN,
            CXL3_TOTAL_MEM_BYTES_DEFAULT,
        ))
    );
}
