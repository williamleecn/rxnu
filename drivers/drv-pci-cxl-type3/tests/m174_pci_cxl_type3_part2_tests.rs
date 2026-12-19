#![forbid(unsafe_code)]

use drv_pci_cxl_type3::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use std::sync::Arc;

#[test]
fn test_m174_06_set_lsa_and_get_lsa_payload_round_trip_and_bounds() {
    let ctrl = PciCxlType3Controller::from_simulated_for_test(2).unwrap();

    // Write a 16-byte CXL Label signature at LSA offset 32 (`SET_LSA = 0x4103`).
    let mut set_in = [0u8; 24];
    set_in[0..4].copy_from_slice(&32u32.to_le_bytes()); // offset = 32
    set_in[8..24].copy_from_slice(b"RXNU-CXL-LSA-035");
    assert_eq!(
        ctrl.submit_mailbox_payload(CXL_MBOX_OP_SET_LSA, &set_in, &mut []),
        Ok((0, 0, 268_435_456))
    );

    // Read back 16 bytes from LSA offset 32 (`GET_LSA = 0x4102`).
    let mut get_in = [0u8; 8];
    get_in[0..4].copy_from_slice(&32u32.to_le_bytes());
    get_in[4..8].copy_from_slice(&16u32.to_le_bytes());
    let mut lsa_out = [0u8; 16];
    assert_eq!(
        ctrl.submit_mailbox_payload(CXL_MBOX_OP_GET_LSA, &get_in, &mut lsa_out),
        Ok((0, 16, 268_435_456))
    );
    assert_eq!(&lsa_out, b"RXNU-CXL-LSA-035");

    // Out-of-bounds LSA read beyond `262_144` bytes yields `CXL_MBOX_RET_INVALID_INPUT` (`2`).
    let mut oob_in = [0u8; 8];
    oob_in[0..4].copy_from_slice(&(CXL_DEFAULT_LSA_SIZE_BYTES as u32).to_le_bytes());
    oob_in[4..8].copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        ctrl.submit_mailbox_payload(CXL_MBOX_OP_GET_LSA, &oob_in, &mut lsa_out),
        Ok((CXL_MBOX_RET_INVALID_INPUT as u32, 0, 268_435_456))
    );
}

#[test]
fn test_m174_07_custom_multi_gib_geometry_fallbacks_and_argument_guards() {
    assert_eq!(
        PciCxlType3Controller::from_simulated_with_config_for_test(2, 0, 262_144, 1).err(),
        Some(KernReturn::InvalidArgument)
    );

    // `pci_bus == 0` -> Bus `2`, `serial_number == 0` -> `0x5258_4E55_0000_0035`, `4 * 256 MiB` = `1024 MiB`.
    let ctrl =
        PciCxlType3Controller::from_simulated_with_config_for_test(0, 4, 512 * 1024, 0).unwrap();
    assert_eq!(ctrl.pci_bus(), 2);
    assert_eq!(ctrl.total_mem_mb(), 1024);
    assert_eq!(ctrl.total_mem_bytes(), 1_073_741_824);
    assert_eq!(ctrl.lsa_size_kb(), 512);
    assert_eq!(ctrl.serial_number(), CXL_TYPE3_DEFAULT_SERIAL_NUMBER);
    assert_eq!(
        ctrl.controller_info(),
        (2, 1024, 512, 0x5258_4E55_0000_0035, 0x4C00_0000)
    );

    let seq0 = ctrl.telemetry_sequence();
    assert_eq!(
        ctrl.probe_mailbox_command(0, 0),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 2049),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.read_reg_u32(0x089), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u64(0x094), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.read_reg_u32(CXL_TYPE3_BAR2_MMIO_BYTES),
        Err(KernReturn::InvalidArgument)
    );

    // Rejected calls must never mutate `SeqLock` sequence or telemetry counters!
    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().mbox_commands, 0);
}

#[test]
fn test_m174_08_native_4kib_host_iomem_window_compatibility() {
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0800) {
        assert_eq!(
            PciCxlType3Controller::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    // `BAR2` is `4096` bytes (`0x1000`), fitting `IoMem::alloc_ram_backed_test_window(4096)` 100% natively!
    match IoMem::alloc_ram_backed_test_window(CXL_TYPE3_BAR2_MMIO_BYTES) {
        Ok(bar2) => {
            let ctrl = PciCxlType3Controller::from_mmio_for_test(bar2).unwrap();
            assert_eq!(ctrl.bar2_len_bytes(), 4096);
            assert_eq!(
                ctrl.controller_info(),
                (2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000)
            );
            assert_eq!(
                ctrl.probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0),
                Ok((0, 67, 268_435_456))
            );
            assert_eq!(
                ctrl.probe_mailbox_command(CXL_MBOX_OP_LOGS_GET_SUPPORTED, 0),
                Ok((0, 28, 268_435_456))
            );
            assert_eq!(ctrl.telemetry_snapshot().mbox_commands, 2);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m174_09_seqlock_even_sequence_parity_and_apple_intel_cxl_type3_ioreg() {
    let sl = SeqLock::new(CxlType3Telemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.total_mem_mb = 256;
    raw.mbox_commands = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), raw);

    let ctrl = PciCxlType3Controller::from_simulated_for_test(2).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);

    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0),
        Ok((0, 67, 268_435_456))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);

    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_GET_PARTITION_INFO, 0),
        Ok((0, 32, 268_435_456))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 35);
    assert_eq!(snap.pci_bus, 2);
    assert_eq!(snap.cap_count, 3);
    assert_eq!(snap.doe_cap_offset, 0x0190);
    assert_eq!(snap.total_mem_mb, 256);
    assert_eq!(snap.lsa_size_kb, 256);
    assert_eq!(snap.total_mem_bytes, 268_435_456);
    assert_eq!(snap.serial_number, 0x5258_4E55_0000_0035);
    assert_eq!(snap.iova_base, 0x4C00_0000);
    assert_eq!(snap.mbox_commands, 2);
    assert_eq!(snap.last_opcode, CXL_MBOX_OP_GET_PARTITION_INFO);
    assert_eq!(snap.last_ret_code, 0);
    assert_eq!(snap.last_payload_out_len, 32);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=35"));
    assert!(summary.contains("pci_bus=2"));
    assert!(summary.contains("iova_base=0x4c000000"));
    assert!(summary.contains("mem_mb=256"));
    assert!(summary.contains("lsa_kb=256"));
    assert!(summary.contains("sn=0x52584e5500000035"));
    assert!(summary.contains("mbox_cmds=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleIntelCxlType3Controller");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_CXL_TYPE3_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleIntelCxlType3Controller"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_CXL_TYPE3_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(35)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4C00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("TotalMemoryMB"), Some(&OsValue::u64(256)));
    assert_eq!(
        props.get("TotalMemoryBytes"),
        Some(&OsValue::u64(268_435_456))
    );
    assert_eq!(props.get("LsaSizeKB"), Some(&OsValue::u64(256)));
    assert_eq!(
        props.get("SerialNumber"),
        Some(&OsValue::u64(0x5258_4E55_0000_0035))
    );
    assert_eq!(props.get("DoeCapOffset"), Some(&OsValue::u64(0x0190)));
    assert_eq!(props.get("MailboxCommands"), Some(&OsValue::u64(2)));

    match IntelVtdEngine::init_passthrough() {
        Ok(engine) => {
            let drv = PciCxlType3Driver::new(Arc::new(engine));
            assert_eq!(drv.driver_name(), "drv-pci-cxl-type3");
            assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleIntelCxlType3Controller");
            assert_eq!(drv.match_rules().len(), 1);
            assert!(drv.controller().is_none());
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}
