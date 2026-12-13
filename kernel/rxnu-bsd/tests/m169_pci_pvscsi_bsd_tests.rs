//! Stage M169 (`v32.4.0`, Phase XXXIV) — External Host Integration Tests for BSD `/dev/pvscsi0`
//! (`PciPvscsiSubsystem`), VMware Paravirtual SCSI (`PVSCSI`, `15ad:07c0`, Secondary PCIe Bus
//! `01:00.0` behind `00:1e.0` `pcie-root-port`, Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`)
//! Presence Attach, `PvscsiInfoWire` (`24B`) & `PvscsiRingProbeWire` (`16B`) Codecs, Superuser
//! `Eperm` & Invalid Opcode/Target/AllocLen `Einval` Guards, Hardware Hook Bridge Invocation,
//! Status Snapshot Reads, `/dev/pvscsi0` `ioctl`s, Monotonic Even-Parity `SeqLock` Telemetry, and
//! `sysctl [1, 250]` (`kern.pci_pvscsi_summary`).

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_pvscsi::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m169_01_pci_pvscsi_constants_and_wire_codecs() {
    assert_eq!(DEV_PVSCSI0_PATH, "/dev/pvscsi0");
    assert_eq!(KERN_PCI_PVSCSI_SUMMARY_OID, 250);
    assert_eq!(CTL_KERN_PCI_PVSCSI_SUMMARY, 250);
    assert_eq!(
        (PVSCSI_BSD_VENDOR_ID, PVSCSI_BSD_DEVICE_ID),
        (0x15AD, 0x07C0)
    );
    assert_eq!(PVSCSI_VTD_DOMAIN_ID, 34);
    assert_eq!(PVSCSI_SECONDARY_BUS_DEFAULT, 1);
    assert_eq!(PVSCSI_DMA_IOVA_BASE_DEFAULT, 0x4B00_0000);
    assert_eq!(
        (PVSCSI_REQ_RING_SLOTS_DEFAULT, PVSCSI_CMP_RING_SLOTS_DEFAULT),
        (32, 128)
    );
    assert_eq!(PVSCSI_BTSTAT_SUCCESS, 0);
    assert_eq!((SCSI_OP_INQUIRY_PVSCSI, PVSCSI_INQUIRY_STD_LEN), (0x12, 36));
    assert_eq!(
        (PVSCSI_INFO_WIRE_LEN, PVSCSI_RING_PROBE_WIRE_LEN),
        (24, 16)
    );
    assert_eq!(
        (PVSCSI_IOC_GET_INFO, PVSCSI_IOC_INQUIRY_PROBE),
        (0x4018_5601, 0xC010_5602)
    );

    let info = PvscsiInfoWire::new(0x15AD, 0x07C0, 34, 1, 1, 32, 128, 0x4B00_0000);
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 24);
    assert_eq!(PvscsiInfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        PvscsiInfoWire::decode(&PvscsiInfoWire::zeroed().encode()),
        Some(PvscsiInfoWire::default())
    );
    assert_eq!(PvscsiInfoWire::decode(&info_raw[..23]), None);
    assert_eq!(PvscsiInfoWire::decode(&[]), None);

    let probe = PvscsiRingProbeWire::new(SCSI_OP_INQUIRY_PVSCSI, 0, 0, 96, 0, 36);
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 16);
    assert_eq!(PvscsiRingProbeWire::decode(&probe_raw), Some(probe));

    let req = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 3, 36);
    assert_eq!(
        (
            req.cdb_opcode,
            req.target_id,
            req.reserved,
            req.alloc_len,
            req.out_host_status,
            req.out_xfer_bytes,
        ),
        (0x12, 3, 0, 36, 0, 0)
    );
    assert_eq!(PvscsiRingProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(PvscsiRingProbeWire::decode(&probe_raw[..15]), None);
    assert_eq!(PvscsiRingProbeWire::decode(&[]), None);
}

#[test]
fn test_m169_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    // Undersized buffer returns Einval without incrementing info_queries or SeqLock.
    let mut short_buf = [0u8; 23];
    assert_eq!(
        sub.ioctl(100, 501, PVSCSI_IOC_GET_INFO, &mut short_buf),
        Err(Errno::Einval)
    );
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().info_queries, 0);

    // Offline default GET_INFO succeeds even for unprivileged caller (euid 501).
    let mut info_buf = [0u8; PVSCSI_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(100, 501, PVSCSI_IOC_GET_INFO, &mut info_buf),
        Ok(PVSCSI_INFO_WIRE_LEN)
    );
    let offline = PvscsiInfoWire::decode(&info_buf).unwrap();
    assert_eq!(
        (
            offline.vendor_id,
            offline.device_id,
            offline.vtd_domain,
            offline.pci_bus,
            offline.hw_online,
            offline.req_ring_slots,
            offline.cmp_ring_slots,
            offline.dma_iova_base,
        ),
        (0x15AD, 0x07C0, 34, 1, 0, 32, 128, 0x4B00_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Attach live PCIe secondary bus presence and verify GET_INFO reflects updated parameters.
    sub.attach_pci_presence(true, 2, 64, 256, 0x4B00_0000, 34);
    assert!(sub.hw_attached());
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_GET_INFO, &mut info_buf),
        Ok(PVSCSI_INFO_WIRE_LEN)
    );
    let online = PvscsiInfoWire::decode(&info_buf).unwrap();
    assert_eq!(
        (
            online.vendor_id,
            online.device_id,
            online.vtd_domain,
            online.pci_bus,
            online.hw_online,
            online.req_ring_slots,
            online.cmp_ring_slots,
            online.dma_iova_base,
        ),
        (0x15AD, 0x07C0, 34, 2, 1, 64, 256, 0x4B00_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    // Zero capability fields fall back cleanly to canonical Stage M169 defaults.
    sub.attach_pci_presence(false, 0, 0, 0, 0, 0);
    let fallback = sub.query_controller_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.pci_bus,
            fallback.req_ring_slots,
            fallback.cmp_ring_slots,
            fallback.dma_iova_base,
        ),
        (0, 34, 1, 32, 128, 0x4B00_0000)
    );
}

#[test]
fn test_m169_03_inquiry_probe_round_trip_fallback_clamping() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    sub.attach_pci_presence(true, 1, 32, 128, 0x4B00_0000, 34);

    // Standard 96-byte INQUIRY buffer clamps fallback xfer_bytes to PVSCSI_INQUIRY_STD_LEN (36).
    let mut buf = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, 96).encode();
    assert_eq!(
        sub.ioctl(42, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut buf),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    let out = PvscsiRingProbeWire::decode(&buf).unwrap();
    assert_eq!(
        (
            out.cdb_opcode,
            out.target_id,
            out.alloc_len,
            out.out_host_status,
            out.out_xfer_bytes,
        ),
        (SCSI_OP_INQUIRY_PVSCSI, 0, 96, PVSCSI_BTSTAT_SUCCESS, 36)
    );
    assert_eq!(
        sub.last_probe_record(),
        (42, SCSI_OP_INQUIRY_PVSCSI, 0, PVSCSI_BTSTAT_SUCCESS, 36)
    );

    // Smaller 18-byte allocation clamps fallback xfer_bytes to 18.
    let mut short_inq = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 15, 18).encode();
    assert_eq!(
        sub.ioctl(77, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut short_inq),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    let out_short = PvscsiRingProbeWire::decode(&short_inq).unwrap();
    assert_eq!(
        (out_short.out_host_status, out_short.out_xfer_bytes),
        (PVSCSI_BTSTAT_SUCCESS, 18)
    );
    assert_eq!(sub.telemetry_snapshot().inquiry_probes, 2);
}

#[test]
fn test_m169_04_inquiry_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, 36).encode();
    assert_eq!(
        sub.ioctl(500, 501, PVSCSI_IOC_INQUIRY_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.submit_inquiry_probe_raw(500, 1000, SCSI_OP_INQUIRY_PVSCSI, 0, 36),
        Err(Errno::Eperm)
    );
    // `ioctl_for_proc(None, ...)` treats missing process credentials as unprivileged.
    assert_eq!(
        sub.ioctl_for_proc(None, PVSCSI_IOC_INQUIRY_PROBE, &mut req_buf),
        Err(Errno::Eperm)
    );

    // Failed Eperm attempts must never increment inquiry_probes or mutate SeqLock.
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().inquiry_probes, 0);
}

#[test]
fn test_m169_05_inquiry_probe_invalid_opcode_target_alloc_len_and_unknown_cmd_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_pvscsi_hw_hooks(None, None);

    let sub = PciPvscsiSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    // 1. Invalid cdb_opcode == 0 -> Einval
    let mut bad_op = PvscsiRingProbeWire::new_req(0, 0, 36).encode();
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut bad_op),
        Err(Errno::Einval)
    );

    // 2. Invalid target_id >= 16 -> Einval
    for bad_target in [16u8, 17u8, u8::MAX] {
        let mut bad_tgt =
            PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, bad_target, 36).encode();
        assert_eq!(
            sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut bad_tgt),
            Err(Errno::Einval)
        );
    }

    // 3. Invalid alloc_len == 0 or > 4096 -> Einval
    for bad_len in [0u32, 4097u32, 65536u32, u32::MAX] {
        let mut bad_alloc =
            PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 0, bad_len).encode();
        assert_eq!(
            sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut bad_alloc),
            Err(Errno::Einval)
        );
    }

    // 4. Undersized ioctl buffer -> Einval; unknown command -> Enotty
    let mut tiny = [0u8; 15];
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut tiny),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 24];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));

    // Boundary alloc_len == 1 and alloc_len == 4096 at target_id == 15 succeed.
    let mut min_ok = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 15, 1).encode();
    let mut max_ok = PvscsiRingProbeWire::new_req(SCSI_OP_INQUIRY_PVSCSI, 15, 4096).encode();
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut min_ok),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    assert_eq!(
        PvscsiRingProbeWire::decode(&min_ok).unwrap().out_xfer_bytes,
        1
    );
    assert_eq!(
        sub.ioctl(1, 0, PVSCSI_IOC_INQUIRY_PROBE, &mut max_ok),
        Ok(PVSCSI_RING_PROBE_WIRE_LEN)
    );
    assert_eq!(
        PvscsiRingProbeWire::decode(&max_ok).unwrap().out_xfer_bytes,
        PVSCSI_INQUIRY_STD_LEN
    );
}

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
