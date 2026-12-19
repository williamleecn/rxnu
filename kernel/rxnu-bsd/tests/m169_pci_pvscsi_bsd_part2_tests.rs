#![forbid(unsafe_code)]

//! Stage M169 (`v32.4.0`, Phase XXXIV) — External Host Integration Tests for BSD `/dev/pvscsi0`
//! (`PciPvscsiSubsystem`) Hardware Hooks, Status Snapshot, `SeqLock` Telemetry, and User-VA
//! `ioctl`s (Part 2: `06..09`).

use std::sync::{Arc, Mutex};

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_pvscsi::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m169_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_pvscsi_hw_info() -> Option<(u8, u32, u32, u64)> {
        Some((3, 64, 256, 0x4B00_4000))
    }

    fn mock_pvscsi_hw_probe(cdb_opcode: u8, target_id: u8, alloc_len: u32) -> Option<(u32, u32)> {
        let status = if target_id == 0 {
            PVSCSI_BTSTAT_SUCCESS
        } else {
            0x000B
        };
        let xfer = if cdb_opcode == SCSI_OP_INQUIRY_PVSCSI && target_id == 0 {
            alloc_len.min(64)
        } else {
            0
        };
        Some((status, xfer))
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(Some(mock_pvscsi_hw_info), Some(mock_pvscsi_hw_probe));
    assert!(has_hw_pci_pvscsi());

    GLOBAL_PCI_PVSCSI.reset_for_test();
    assert!(GLOBAL_PCI_PVSCSI.hw_attached());

    let mut info_buf = [0u8; PVSCSI_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_PVSCSI.ioctl(1, 0, PVSCSI_IOC_GET_INFO, &mut info_buf),
        Ok(PVSCSI_INFO_WIRE_LEN)
    );
    let info = PvscsiInfoWire::decode(&info_buf).unwrap();
    assert_eq!(
        (
            info.hw_online,
            info.pci_bus,
            info.req_ring_slots,
            info.cmp_ring_slots,
            info.dma_iova_base,
        ),
        (1, 3, 64, 256, 0x4B00_4000)
    );

    let mut probe0 = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, 96).encode();
    assert_eq!(
        GLOBAL_PCI_PVSCSI.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut probe0),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    let res0 = PvscsiRingProbeWire::decode(&probe0).unwrap();
    assert_eq!((res0.out_host_status, res0.out_xfer_bytes), (0, 64));

    let mut probe2 = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 2, 96).encode();
    assert_eq!(
        GLOBAL_PCI_PVSCSI.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut probe2),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    let res2 = PvscsiRingProbeWire::decode(&probe2).unwrap();
    assert_eq!((res2.out_host_status, res2.out_xfer_bytes), (0x000B, 0));

    // Unregister hooks and reset GLOBAL_PCI_PVSCSI cleanly for subsequent tests.
    register_pci_pvscsi_hw_hooks(None, None);
    assert!(!has_hw_pci_pvscsi());
    GLOBAL_PCI_PVSCSI.reset_for_test();
    assert!(!GLOBAL_PCI_PVSCSI.hw_attached());
    assert_eq!(GLOBAL_PCI_PVSCSI.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_PVSCSI.telemetry_snapshot().inquiry_probes, 0);
}

#[test]
fn test_m169_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    sub.attach_pci_presence(true, 1, 32, 128, 0x4B00_0000, 34);

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert!(expected.starts_with(
        "PVSCSI 15ad:07c0 hw_pci=1 vtd_domain=34 pci_bus=1 iova=0x4b000000 req_slots=32 cmp_slots=128 info_queries=0 inquiry_probes=0\n"
    ));
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 17];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 6];
    assert_eq!(sub.read_at(0, &mut head), Ok(6));
    assert_eq!(&head, b"PVSCSI");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m169_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=34 pci_bus=1 req_slots=32 cmp_slots=128 info_queries=0 inquiry_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(true, 1, 32, 128, 0x4B00_0000, 34);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; PVSCSI_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_GET_INFO, &mut info_buf),
        Ok(PVSCSI_INFO_WIRE_LEN)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, 36).encode();
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut probe_buf),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=34 pci_bus=1 req_slots=32 cmp_slots=128 info_queries=1 inquiry_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    // reset_for_test clears counters while advancing SeqLock monotonically (+2 -> 8).
    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=34 pci_bus=1 req_slots=32 cmp_slots=128 info_queries=0 inquiry_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m169_09_bsd_process_ioctl_for_proc_and_va_ioctl_dev_pvscsi0() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::default();
    sub.attach_pci_presence(true, 1, 32, 128, 0x4B00_0000, 34);

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(16901, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(16902, 501, Arc::clone(&vfs), false);

    // Buffer-based ioctl_for_proc checks root vs unprivileged BsdProcess.
    let mut probe_buf = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 1, 36).encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), PVSCSI_IOC_INQUIRY_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), PVSCSI_IOC_INQUIRY_PROBE, &mut probe_buf),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    assert_eq!(
        PvscsiRingProbeWire::decode(&probe_buf)
            .unwrap()
            .out_xfer_bytes,
        36
    );

    // Virtual-address ioctl_dev_pvscsi0 checks null pointer Efault, user Eperm, and root round-trip.
    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [PVSCSI_IOC_GET_INFO, PVSCSI_IOC_INQUIRY_PROBE] {
        assert_eq!(sub.ioctl_dev_pvscsi0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_pvscsi0(0xCAFE_BABE, root_va, &root_proc),
        Err(Errno::Enotty)
    );

    assert_eq!(
        sub.ioctl_dev_pvscsi0(PVSCSI_IOC_GET_INFO, root_va, &root_proc),
        Ok(0)
    );
    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, PVSCSI_INFO_WIRE_LEN)
        .unwrap();
    let decoded_info = PvscsiInfoWire::decode(&raw_info).unwrap();
    assert_eq!(
        (decoded_info.vendor_id, decoded_info.device_id, decoded_info.vtd_domain),
        (0x15AD, 0x07C0, 34)
    );

    let req = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, 48).encode();
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_pvscsi0(PVSCSI_IOC_INQUIRY_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_pvscsi(PVSCSI_IOC_INQUIRY_PROBE, root_va + 0x40, &root_proc),
        Ok(0)
    );
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, PVSCSI_RING_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        PvscsiRingProbeWire::decode(&raw_probe),
        Some(PvscsiRingProbeWire::new(
            SCSI_OP_INQUIRY_PVSCSI,
            0,
            0,
            48,
            PVSCSI_BTSTAT_SUCCESS,
            36,
        ))
    );
}
