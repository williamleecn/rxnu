//! Stage M174 (`v33.4.0`, Phase XXXV) — `drv-pci-cxl-type3` Secondary PCIe `Bus 2` (`02:00.0`
//! behind `00:1e.1` `pcie-root-port` `rp2` `1b36:000c`) Intel CXL 2.0 Type-3 Compute Express Link
//! Memory Expander & Primary Mailbox / HDM / DOE Controller (`cxl-type3` `8086:0d93`, Class
//! `0x05/0x02/0x10`, Intel VT-d Domain `35`, `IOVA = 0x4C00_0000`, `BAR2` `4 KiB` Device Status &
//! Primary Mailbox MMIO + Native `4096`-Byte Host `IoMem` Compatibility), `67B` `Identify Memory
//! Device` (`0x4000`) & `40B` `CDAT` Wire Codecs, `LSA` Round-Trip, and `SeqLock<CxlType3Telemetry>`
//! / `AppleIntelCxlType3Controller` `IoRegistry` Integration Suite.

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
fn test_m174_01_exact_pci_match_rule_secondary_bus2_and_vtd_domain35_layout() {
    assert_eq!(CXL_TYPE3_PCI_VENDOR_ID, 0x8086);
    assert_eq!(CXL_TYPE3_PCI_DEVICE_ID, 0x0D93);
    assert_eq!(CXL_TYPE3_PCI_CLASS, 0x05);
    assert_eq!(CXL_TYPE3_PCI_SUBCLASS, 0x02);
    assert_eq!(CXL_TYPE3_PCI_PROG_IF, 0x10);

    assert_eq!(PCIE_ROOT_PORT_VENDOR_ID, 0x1B36);
    assert_eq!(PCIE_ROOT_PORT_DEVICE_ID, 0x000C);
    assert_eq!(PCIE_ROOT_PORT_DEFAULT_DEV, 0x1E);
    assert_eq!(PCIE_ROOT_PORT_RP2_FUNC, 0x01);
    assert_eq!(CXL_TYPE3_SECONDARY_BUS_DEFAULT, 2);

    // Must bind ONLY exact vendor/device `8086:0d93` (`cxl-type3`), with no wildcard class fallback.
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES.len(), 1);
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES[0].vendor_id, Some(0x8086));
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES[0].device_id, Some(0x0D93));
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(CXL_TYPE3_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_CXL_TYPE3_DOMAIN_ID, 35);
    assert_eq!(CXL_TYPE3_VTD_DOMAIN_ID, 35);
    assert_eq!(CXL_TYPE3_DMA_IOVA_BASE, 0x4C00_0000);
    assert!(CXL_TYPE3_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(CXL_TYPE3_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(CXL_TYPE3_DMA_PAGE_BYTES, 4096);
    assert_eq!(CXL_TYPE3_DMA_PAGES, 4);
    assert_eq!(CXL_TYPE3_DMA_REGION_BYTES, 16_384);

    assert_eq!(CXL_TYPE3_IDENTIFY_DMA_IOVA, 0x4C00_0000);
    assert_eq!(CXL_TYPE3_CDAT_SUMMARY_DMA_IOVA, 0x4C00_0100);
    assert_eq!(CXL_TYPE3_MBOX_IN_DMA_IOVA, 0x4C00_1000);
    assert_eq!(CXL_TYPE3_MBOX_OUT_DMA_IOVA, 0x4C00_2000);
    assert_eq!(CXL_TYPE3_LSA_DMA_IOVA, 0x4C00_3000);

    assert_eq!(PCI_EXT_CAP_ID_DSN, 0x0003);
    assert_eq!(PCI_EXT_CAP_DSN_LO_OFFSET, 0x0104);
    assert_eq!(PCI_EXT_CAP_DSN_HI_OFFSET, 0x0108);
    assert_eq!(CXL_TYPE3_DEFAULT_SERIAL_NUMBER, 0x5258_4E55_0000_0035);
    assert_eq!(PCI_EXT_CAP_ID_DVSEC, 0x0023);
    assert_eq!(CXL_DVSEC_VENDOR_ID, 0x1E98);
    assert_eq!(PCI_EXT_CAP_ID_DOE, 0x002E);
    assert_eq!(CXL_QEMU_DOE_CAP_OFFSET_DEFAULT, 0x0190);

    assert_eq!(IOREG_CXL_TYPE3_CLASS, "AppleIntelCxlType3Controller");
    assert_eq!(IOREG_CXL_TYPE3_DRIVER_NAME, "drv-pci-cxl-type3");
    assert_eq!(
        IOREG_CXL_TYPE3_BUNDLE_ID,
        "com.rxnu.driver.AppleIntelCxlType3Controller"
    );
}

#[test]
fn test_m174_02_qemu_cxl_type3_bar2_4k_register_map_and_cap_array_codecs() {
    assert_eq!(CXL_TYPE3_BAR0_COMPONENT_INDEX, 0);
    assert_eq!(CXL_TYPE3_BAR0_COMPONENT_BYTES, 0x1_0000);
    assert_eq!(CXL_TYPE3_BAR2_MMIO_INDEX, 2);
    assert_eq!(CXL_TYPE3_BAR2_MMIO_BYTES, 0x1000);
    assert_eq!(CXL_TYPE3_MIN_MMIO_BYTES, 0x1000);
    assert_eq!(CXL_TYPE3_BAR4_MSIX_INDEX, 4);

    assert_eq!(CXL_DEV_CAP_ARRAY_OFFSET, 0x000);
    assert_eq!(CXL_QEMU_DEV_CAP_COUNT, 3);
    assert_eq!(CXL_DEV_CAP_HDR0_QEMU_RAW, 0x0000_0003_0001_0000);
    assert_eq!(CXL_DEV_STATUS_OFFSET, 0x080);
    assert_eq!(CXL_MB_CAP_OFFSET, 0x088);
    assert_eq!(CXL_MB_CTRL_OFFSET, 0x08C);
    assert_eq!(CXL_MB_CMD_OFFSET, 0x090);
    assert_eq!(CXL_MB_STS_OFFSET, 0x098);
    assert_eq!(CXL_MB_BG_CMD_STS_OFFSET, 0x0A0);
    assert_eq!(CXL_MB_PAYLOAD_OFFSET, 0x0A8);
    assert_eq!(CXL_MB_PAYLOAD_BYTES, 2048);
    assert_eq!(CXL_MB_PAYLOAD_END_OFFSET, 0x8A8);
    assert_eq!(CXL_MEMDEV_STS_OFFSET, 0x8A8);
    assert_eq!(CXL_MEMDEV_STS_QEMU_DEFAULT, 0x14);

    let cap_mb = CxlDevCapEntryWire::new(0x0002, 1, 0x088, 0x820);
    let raw_cap = cap_mb.encode();
    assert_eq!(&raw_cap[0..4], &0x0001_0002u32.to_le_bytes());
    assert_eq!(&raw_cap[4..8], &0x0000_0088u32.to_le_bytes());
    assert_eq!(&raw_cap[8..12], &0x0000_0820u32.to_le_bytes());
    assert_eq!(CxlDevCapEntryWire::decode(&raw_cap), Some(cap_mb));
    assert_eq!(CxlDevCapEntryWire::decode(&raw_cap[..15]), None);

    let cmd = CxlMboxCmdRegWire::new(CXL_MBOX_OP_IDENTIFY_MEMDEV, 67);
    assert_eq!(cmd.encode_u64(), 0x0000_0000_0043_4000);
    assert_eq!(CxlMboxCmdRegWire::decode_u64(cmd.encode_u64()), cmd);

    let sts = CxlMboxStsRegWire::new(false, CXL_MBOX_RET_UNSUPPORTED, 0x1234);
    assert_eq!(sts.encode_u64(), 0x1234_0003_0000_0000);
    assert_eq!(CxlMboxStsRegWire::decode_u64(sts.encode_u64()), sts);
}

#[test]
fn test_m174_03_identify_memdev_67b_and_cdat_40b_wire_codecs_exact_offsets() {
    assert_eq!(CxlIdentifyMemDevWire::SIZE, 67);
    let id = CxlIdentifyMemDevWire::qemu_default();
    assert_eq!(id.total_capacity_bytes(), 268_435_456);
    assert_eq!(id.total_mem_mb(), 256);
    assert_eq!(id.lsa_size, 262_144);
    assert_eq!(id.lsa_size_kb(), 256);

    let raw = id.encode();
    assert_eq!(raw.len(), 67);
    assert_eq!(&raw[0..16], b"BWFW VERSION 00\0");
    assert_eq!(
        u64::from_le_bytes(raw[CXL_IDENTIFY_TOTAL_CAP_OFFSET..24].try_into().unwrap()),
        1
    );
    assert_eq!(
        u64::from_le_bytes(raw[CXL_IDENTIFY_PERSISTENT_CAP_OFFSET..40].try_into().unwrap()),
        1
    );
    assert_eq!(
        u64::from_le_bytes(raw[CXL_IDENTIFY_LSA_SIZE_OFFSET..64].try_into().unwrap()),
        0x0004_0000
    );
    assert_eq!(&raw[CXL_IDENTIFY_POISON_MAX_MER_OFFSET..67], &[0, 0, 0]);
    assert_eq!(CxlIdentifyMemDevWire::decode(&raw), Some(id));
    assert_eq!(CxlIdentifyMemDevWire::decode(&raw[..66]), None);

    let cdat = CxlCdatSummaryWire::from_identify(&id, 1);
    let mut raw_cdat = cdat.encode();
    let checksum: u8 = raw_cdat.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    assert_eq!(checksum, 0);
    assert_eq!(CxlCdatSummaryWire::decode(&raw_cdat), Some(cdat));
    assert_eq!(cdat.dpa_base, 0);
    assert_eq!(cdat.dpa_length, 268_435_456);
    assert_eq!(cdat.dsmas_flags, CXL_CDAT_DSMAS_FLAG_NON_VOLATILE);

    // Corrupting a byte must invalidate the CDAT 8-bit checksum!
    raw_cdat[32] ^= 0x01;
    assert_eq!(CxlCdatSummaryWire::decode(&raw_cdat), None);
}

#[test]
fn test_m174_04_simulated_bar2_init_identify_0x4000_and_dma_mirror_verification() {
    let ctrl = PciCxlType3Controller::from_simulated_for_test(2).unwrap();
    assert_eq!(ctrl.bdf().bus, 2);
    assert_eq!(ctrl.bdf().device, 0);
    assert_eq!(ctrl.bdf().function, 0);
    assert_eq!(ctrl.pci_bus(), 2);
    assert_eq!(ctrl.total_mem_mb(), 256);
    assert_eq!(ctrl.total_mem_bytes(), 268_435_456);
    assert_eq!(ctrl.lsa_size_kb(), 256);
    assert_eq!(ctrl.lsa_size_bytes(), 262_144);
    assert_eq!(ctrl.serial_number(), 0x5258_4E55_0000_0035);
    assert_eq!(ctrl.dma_iova_base(), 0x4C00_0000);
    assert_eq!(ctrl.vtd_domain_id(), 35);
    assert_eq!(ctrl.mapped_bar_index(), 2);
    assert_eq!(ctrl.bar2_len_bytes(), 4096);
    assert!(!ctrl.is_vtd_iova_active());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.controller_info(),
        (2, 256, 256, 0x5258_4E55_0000_0035, 0x4C00_0000)
    );
    assert_eq!(
        ctrl.page_bus_addrs(),
        [0x4C00_0000, 0x4C00_1000, 0x4C00_2000, 0x4C00_3000]
    );

    // Verify BAR2 capability & status registers match live QEMU 7.2.22 `cxl-type3`.
    assert_eq!(
        ctrl.read_reg_u64(CXL_DEV_CAP_ARRAY_OFFSET),
        Ok(CXL_DEV_CAP_HDR0_QEMU_RAW)
    );
    assert_eq!(ctrl.read_reg_u32(CXL_MB_CAP_OFFSET), Ok(0x0000_000B));
    assert_eq!(ctrl.read_reg_u32(CXL_MEMDEV_STS_OFFSET), Ok(0x0000_0014));

    // Verify DMA Page 0 (`0x4C00_0000`) holds both the 67B Identify and 40B CDAT mirrors.
    let id_dma = ctrl.read_identify_dma_mirror().unwrap();
    assert_eq!(id_dma, CxlIdentifyMemDevWire::qemu_default());
    let cdat_dma = ctrl.read_cdat_dma_mirror().unwrap();
    assert_eq!(cdat_dma.dpa_length, 268_435_456);

    // Probe `IDENTIFY 0x4000` explicitly via `probe_mailbox_command`.
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 0),
        Ok((0, 67, 268_435_456))
    );
    assert_eq!(ctrl.read_reg_u32(CXL_MB_CTRL_OFFSET), Ok(0));
    assert_eq!(ctrl.read_reg_u64(CXL_MB_CMD_OFFSET), Ok(67u64 << 16));
    assert_eq!(ctrl.read_reg_u64(CXL_MB_STS_OFFSET), Ok(0));
}

#[test]
fn test_m174_05_primary_mailbox_command_suite_fw_logs_partition_and_unsupported() {
    let ctrl = PciCxlType3Controller::from_simulated_for_test(2).unwrap();

    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_EVENTS_GET_RECORDS, 1),
        Ok((0, 32, 268_435_456))
    );
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_FW_UPDATE_GET_INFO, 0),
        Ok((0, 80, 268_435_456))
    );
    let mut fw_info = [0u8; 80];
    assert_eq!(ctrl.read_mbox_out_dma_mirror(&mut fw_info), Ok(80));
    assert_eq!(fw_info[0], 2);
    assert_eq!(fw_info[1], 1);
    assert_eq!(&fw_info[16..32], b"BWFW VERSION 00\0");

    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_TIMESTAMP_GET, 0),
        Ok((0, 8, 268_435_456))
    );
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_LOGS_GET_SUPPORTED, 0),
        Ok((0, 28, 268_435_456))
    );
    let mut logs = [0u8; 28];
    assert_eq!(ctrl.read_mbox_out_dma_mirror(&mut logs), Ok(28));
    assert_eq!(u16::from_le_bytes([logs[0], logs[1]]), 1);
    assert_eq!(&logs[8..24], &CXL_CEL_UUID_BYTES);

    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_GET_PARTITION_INFO, 0),
        Ok((0, 32, 268_435_456))
    );

    // Non-zero input length on `IDENTIFY 0x4000` returns `CXL_MBOX_RET_INVALID_INPUT` (`2`).
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_IDENTIFY_MEMDEV, 4),
        Ok((CXL_MBOX_RET_INVALID_INPUT as u32, 0, 268_435_456))
    );

    // Unimplemented opcodes (`0x4200`, `0xFFFF`) return `CXL_MBOX_RET_UNSUPPORTED` (`3`), `0` bytes.
    assert_eq!(
        ctrl.probe_mailbox_command(CXL_MBOX_OP_GET_HEALTH_INFO, 0),
        Ok((CXL_MBOX_RET_UNSUPPORTED as u32, 0, 268_435_456))
    );
    assert_eq!(
        ctrl.probe_mailbox_command(0xFFFF, 0),
        Ok((CXL_MBOX_RET_UNSUPPORTED as u32, 0, 268_435_456))
    );
}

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
