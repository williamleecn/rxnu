//! Stage M169 (`v32.4.0`, Phase XXXIV) — `drv-pci-pvscsi` Integration Tests (Part 2: Multi-Ring
//! Wraparound, Target `BTSTAT_SELTIMEO`, Invalid Argument Guards, `4 KiB` Host `IoMem` Window
//! Compatibility, and `SeqLock<PvscsiTelemetry>` / `AppleVMwarePVSCSI` `IoRegistry` Suite).

#![forbid(unsafe_code)]

use drv_pci_pvscsi::*;
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m169_05_request_and_completion_ring_wraparound_and_target_seltimeo() {
    let ctrl = PciPvscsiController::from_simulated_with_targets_for_test(1, 0x0001).unwrap();

    for i in 0..35u32 {
        let alloc = if i % 2 == 0 { 36 } else { 96 };
        assert_eq!(
            ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, alloc),
            Ok((BTSTAT_SUCCESS as u32, 36))
        );
    }

    let rs = ctrl.read_rings_state().unwrap();
    assert_eq!(rs.req_prod_idx, 35);
    assert_eq!(rs.req_cons_idx, 35);
    assert_eq!(rs.cmp_prod_idx, 35);
    assert_eq!(rs.cmp_cons_idx, 35);

    let wrapped_req = ctrl.read_req_desc(2).unwrap();
    assert_eq!(wrapped_req.context, PVSCSI_REQ_CONTEXT_MAGIC | 35);
    let cmp34 = ctrl.read_cmp_desc(34).unwrap();
    assert_eq!(cmp34.context, PVSCSI_REQ_CONTEXT_MAGIC | 35);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 7, 36),
        Ok((BTSTAT_SELTIMEO as u32, 0))
    );
    assert_eq!(ctrl.telemetry_snapshot().inquiry_probes, 36);
    assert_eq!(
        ctrl.telemetry_snapshot().last_host_status,
        BTSTAT_SELTIMEO as u32
    );
    assert_eq!(ctrl.telemetry_snapshot().last_xfer_bytes, 0);
}

#[test]
fn test_m169_06_invalid_probe_arguments_and_register_bounds_guards() {
    let ctrl = PciPvscsiController::from_simulated_for_test(0).unwrap();
    assert_eq!(ctrl.pci_bus_number(), 1);
    let seq0 = ctrl.telemetry_sequence();

    assert_eq!(
        ctrl.probe_inquiry_dma(0, 0, 36),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 16, 36),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 0),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 4097),
        Err(KernReturn::InvalidArgument)
    );

    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().inquiry_probes, 0);
    assert_eq!(ctrl.read_rings_state().unwrap().req_prod_idx, 0);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 4096),
        Ok((BTSTAT_SUCCESS as u32, 36))
    );
    let full_req = ctrl.read_req_desc(0).unwrap();
    assert_eq!(full_req.data_len, 4096);
    assert_eq!(full_req.sense_addr, 0);
    assert_eq!(full_req.sense_len, 0);
    assert_eq!(full_req.cdb[4], 255);

    assert_eq!(
        ctrl.read_req_desc(PVSCSI_REQ_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_cmp_desc(PVSCSI_CMP_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.read_reg_u32(0x0003), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.read_reg_u32(PVSCSI_BAR0_MMIO_BYTES),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m169_07_host_4kib_iomem_window_cap_compatibility() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(PVSCSI_BAR0_MMIO_BYTES).err(),
        Some(HalError::InvalidArgument)
    );

    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0400) {
        assert_eq!(
            PciPvscsiController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(4096) {
        Ok(bar0) => {
            let mmio_ctrl = PciPvscsiController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(mmio_ctrl.bar0_len_bytes(), 4096);
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND),
                Ok(PVSCSI_CMD_SETUP_RINGS)
            );
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS),
                Ok(PVSCSI_COMMAND_PROCESSING_SUCCEEDED)
            );
            assert_eq!(
                mmio_ctrl.read_reg_u32(PVSCSI_REG_OFFSET_KICK_NON_RW_IO),
                Ok(0)
            );
            assert_eq!(
                mmio_ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 24),
                Ok((BTSTAT_SUCCESS as u32, 24))
            );
            assert_eq!(mmio_ctrl.telemetry_snapshot().inquiry_probes, 1);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m169_08_seqlock_even_sequence_parity_and_apple_vmware_pvscsi_ioreg() {
    let sl = SeqLock::new(PvscsiTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.inquiry_probes = 1;
    raw.last_xfer_bytes = 36;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciPvscsiController::from_simulated_for_test(1).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_INQUIRY, 0, 36),
        Ok((BTSTAT_SUCCESS as u32, 36))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.probe_inquiry_dma(SCSI_OP_MODE_SENSE_6, 1, 18),
        Ok((BTSTAT_SUCCESS as u32, 18))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 34);
    assert_eq!(snap.pci_bus, 1);
    assert_eq!(snap.req_ring_slots, 32);
    assert_eq!(snap.cmp_ring_slots, 128);
    assert_eq!(snap.iova_base, 0x4B00_0000);
    assert_eq!(snap.adapter_resets, 1);
    assert_eq!(snap.inquiry_probes, 2);
    assert_eq!(snap.last_host_status, 0);
    assert_eq!(snap.last_xfer_bytes, 18);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=34"));
    assert!(summary.contains("pci_bus=1"));
    assert!(summary.contains("iova_base=0x4b000000"));
    assert!(summary.contains("req_slots=32"));
    assert!(summary.contains("cmp_slots=128"));
    assert!(summary.contains("inquiry_probes=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVMwarePVSCSI");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_PVSCSI_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVMwarePVSCSI"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_PVSCSI_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(34)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4B00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("ReqRingSlots"), Some(&OsValue::u64(32)));
    assert_eq!(props.get("CmpRingSlots"), Some(&OsValue::u64(128)));
    assert_eq!(props.get("InquiryProbes"), Some(&OsValue::u64(2)));
}
