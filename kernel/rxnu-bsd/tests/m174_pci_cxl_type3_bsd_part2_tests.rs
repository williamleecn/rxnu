#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — External Host Integration Tests (Part 2: `06..09`) for
//! BSD `/dev/cxl0` Hardware Hook Bridge, Status Snapshot Chunked Reads, Monotonic `SeqLock`
//! Telemetry, `sysctl [1, 255]` (`kern.pci_cxl_type3_summary`), and User-VM `ioctl_dev_cxl0`.

use std::sync::{Arc, Mutex};

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_cxl_type3::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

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
        CxlType3InfoWire::new(
            0x8086,
            0x0D93,
            35,
            4,
            1,
            1024,
            512,
            0x5258_4E55_1234_0035,
            0x4C00_8000
        )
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
