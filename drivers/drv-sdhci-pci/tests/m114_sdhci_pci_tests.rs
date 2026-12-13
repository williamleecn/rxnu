//! Stage M114 (`v21.4.0`) — `drv-sdhci-pci` PCI/VT-d/BAR0 Constants (`1b36:0007`, Class `0x0805`,
//! Intel VT-d Domain `23`, `IOVA = 0x4000_0000`), `Adma2Desc32Wire` 8-Byte Wire Codec, SDHCI v2.00
//! Command & Transfer-Mode Bit Packing (`CMD0/2/3/7/8/16/17/24/55`, `ACMD41`), `from_mmio_for_test`
//! Non-Hanging BAR0 Register Probe, SDSC & SDHC 512-Byte PIO Sector Read/Write Roundtrips, and
//! Lock-Free `SeqLock<SdhciTelemetry>` Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_sdhci_pci::{
    decode_sdhci_command_index, encode_sdhci_command, pack_transfer_and_command, Adma2Desc32Wire,
    SdhciPciController, SdhciTelemetry, ADMA2_ATTR_ACT_TRAN, ADMA2_ATTR_END, ADMA2_ATTR_INT,
    ADMA2_ATTR_VALID, IOREG_SDHCI_BUNDLE_ID, IOREG_SDHCI_CLASS, IOREG_SDHCI_DRIVER_NAME,
    IOREG_SDHCI_TRANSPORT, SDHCI_BAR0_INDEX, SDHCI_BAR0_MIN_BYTES, SDHCI_CMD_DATA_PRESENT,
    SDHCI_CMD_FLAGS_NONE, SDHCI_CMD_FLAGS_R1, SDHCI_CMD_FLAGS_R1B, SDHCI_CMD_FLAGS_R2,
    SDHCI_CMD_FLAGS_R3, SDHCI_CMD_FLAGS_R6, SDHCI_CMD_FLAGS_R7, SDHCI_DMA_IOVA_BASE,
    SDHCI_DMA_PAGE_BYTES, SDHCI_INT_ENABLE_DEFAULT, SDHCI_PCI_CLASS, SDHCI_PCI_DEVICE_ID,
    SDHCI_PCI_MATCH_RULES, SDHCI_PCI_SUBCLASS, SDHCI_PCI_VENDOR_ID, SDHCI_POWER_ON_33V,
    SDHCI_REG_ADMA_ADDR_LO, SDHCI_REG_ARGUMENT, SDHCI_REG_BLOCK_COUNT, SDHCI_REG_BLOCK_SIZE,
    SDHCI_REG_BUFFER_DATA, SDHCI_REG_CAPABILITIES, SDHCI_REG_CLOCK_CTL, SDHCI_REG_COMMAND,
    SDHCI_REG_HOST_CTL, SDHCI_REG_HOST_VERSION, SDHCI_REG_INT_ENABLE, SDHCI_REG_INT_STATUS,
    SDHCI_REG_POWER_CTL, SDHCI_REG_PRESENT_STATE, SDHCI_REG_RESPONSE0, SDHCI_REG_SDMA_ADDR,
    SDHCI_REG_SIGNAL_ENABLE, SDHCI_REG_SW_RESET, SDHCI_REG_TIMEOUT_CTL, SDHCI_REG_TRANSFER_MODE,
    SDHCI_SECTOR_SIZE, SDHCI_SIM_DEFAULT_RCA, SDHCI_TRNS_BLK_CNT_EN, SDHCI_TRNS_READ,
    SD_ACMD41_ARG_HCS_33V, SD_ACMD41_SD_SEND_OP_COND, SD_CMD0_GO_IDLE_STATE, SD_CMD16_SET_BLOCKLEN,
    SD_CMD17_READ_SINGLE_BLOCK, SD_CMD24_WRITE_BLOCK, SD_CMD2_ALL_SEND_CID,
    SD_CMD3_SEND_RELATIVE_ADDR, SD_CMD55_APP_CMD, SD_CMD7_SELECT_CARD, SD_CMD8_ARG_VHS_27_36,
    SD_CMD8_SEND_IF_COND, VTD_SDHCI_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m114_sdhci_pci_match_rule_and_vtd_domain23_constants() {
    assert_eq!(SDHCI_PCI_VENDOR_ID, 0x1B36);
    assert_eq!(SDHCI_PCI_DEVICE_ID, 0x0007);
    assert_eq!(SDHCI_PCI_CLASS, 0x08);
    assert_eq!(SDHCI_PCI_SUBCLASS, 0x05);

    assert_eq!(SDHCI_PCI_MATCH_RULES.len(), 1);
    assert_eq!(SDHCI_PCI_MATCH_RULES[0].vendor_id, Some(0x1B36));
    assert_eq!(SDHCI_PCI_MATCH_RULES[0].device_id, Some(0x0007));
    assert_eq!(SDHCI_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(SDHCI_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(SDHCI_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_SDHCI_DOMAIN_ID, 23);
    assert_eq!(SDHCI_DMA_IOVA_BASE, 0x0000_0000_4000_0000);
    assert_eq!(SDHCI_DMA_PAGE_BYTES, 4096);
    assert_eq!(SDHCI_BAR0_INDEX, 0);
    assert_eq!(SDHCI_BAR0_MIN_BYTES, 256);
    assert_eq!(SDHCI_SECTOR_SIZE, 512);

    assert_eq!(SDHCI_REG_SDMA_ADDR, 0x00);
    assert_eq!(SDHCI_REG_BLOCK_SIZE, 0x04);
    assert_eq!(SDHCI_REG_BLOCK_COUNT, 0x06);
    assert_eq!(SDHCI_REG_ARGUMENT, 0x08);
    assert_eq!(SDHCI_REG_TRANSFER_MODE, 0x0C);
    assert_eq!(SDHCI_REG_COMMAND, 0x0E);
    assert_eq!(SDHCI_REG_RESPONSE0, 0x10);
    assert_eq!(SDHCI_REG_BUFFER_DATA, 0x20);
    assert_eq!(SDHCI_REG_PRESENT_STATE, 0x24);
    assert_eq!(SDHCI_REG_HOST_CTL, 0x28);
    assert_eq!(SDHCI_REG_POWER_CTL, 0x29);
    assert_eq!(SDHCI_REG_CLOCK_CTL, 0x2C);
    assert_eq!(SDHCI_REG_TIMEOUT_CTL, 0x2E);
    assert_eq!(SDHCI_REG_SW_RESET, 0x2F);
    assert_eq!(SDHCI_REG_INT_STATUS, 0x30);
    assert_eq!(SDHCI_REG_INT_ENABLE, 0x34);
    assert_eq!(SDHCI_REG_SIGNAL_ENABLE, 0x38);
    assert_eq!(SDHCI_REG_CAPABILITIES, 0x40);
    assert_eq!(SDHCI_REG_ADMA_ADDR_LO, 0x58);
    assert_eq!(SDHCI_REG_HOST_VERSION, 0xFE);

    assert_eq!(SDHCI_POWER_ON_33V, 0x0F);
    assert_eq!(SDHCI_INT_ENABLE_DEFAULT, 0x01FF_00FB);

    assert_eq!(IOREG_SDHCI_CLASS, "AppleQemuSdhci");
    assert_eq!(IOREG_SDHCI_DRIVER_NAME, "drv-sdhci-pci");
    assert_eq!(IOREG_SDHCI_BUNDLE_ID, "com.rxnu.driver.AppleQemuSdhci");
    assert_eq!(IOREG_SDHCI_TRANSPORT, "PCIe-MMIO-SDHCI");
}

#[test]
fn test_m114_adma2_desc32_wire_8b_codec_roundtrip() {
    assert_eq!(Adma2Desc32Wire::SIZE, 8);
    assert_eq!(ADMA2_ATTR_VALID, 0x01);
    assert_eq!(ADMA2_ATTR_END, 0x02);
    assert_eq!(ADMA2_ATTR_INT, 0x04);
    assert_eq!(ADMA2_ATTR_ACT_TRAN, 0x20);

    let desc = Adma2Desc32Wire {
        attr: ADMA2_ATTR_VALID | ADMA2_ATTR_END | ADMA2_ATTR_INT | ADMA2_ATTR_ACT_TRAN,
        length: 512,
        iova_addr: 0x4000_0200,
    };
    let wire = desc.encode();
    assert_eq!(wire, [0x27, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x40]);
    assert_eq!(Adma2Desc32Wire::decode(&wire), Some(desc));
    assert_eq!(Adma2Desc32Wire::decode(&wire[..7]), None);
    assert_eq!(Adma2Desc32Wire::decode(&[]), None);

    let single = Adma2Desc32Wire::single_sector(0x4000_0200);
    assert_eq!(single.attr, 0x0023);
    assert_eq!(single.length, 512);
    assert_eq!(single.iova_addr, 0x4000_0200);
    assert_eq!(Adma2Desc32Wire::decode(&single.encode()), Some(single));
}

#[test]
fn test_m114_sdhci_command_and_transfer_mode_bit_packing() {
    assert_eq!(SD_CMD0_GO_IDLE_STATE, 0);
    assert_eq!(SD_CMD2_ALL_SEND_CID, 2);
    assert_eq!(SD_CMD3_SEND_RELATIVE_ADDR, 3);
    assert_eq!(SD_CMD7_SELECT_CARD, 7);
    assert_eq!(SD_CMD8_SEND_IF_COND, 8);
    assert_eq!(SD_CMD16_SET_BLOCKLEN, 16);
    assert_eq!(SD_CMD17_READ_SINGLE_BLOCK, 17);
    assert_eq!(SD_CMD24_WRITE_BLOCK, 24);
    assert_eq!(SD_CMD55_APP_CMD, 55);
    assert_eq!(SD_ACMD41_SD_SEND_OP_COND, 41);
    assert_eq!(SD_CMD8_ARG_VHS_27_36, 0x0000_01AA);
    assert_eq!(SD_ACMD41_ARG_HCS_33V, 0x40FF_8000);

    assert_eq!(encode_sdhci_command(SD_CMD0_GO_IDLE_STATE, SDHCI_CMD_FLAGS_NONE), 0x0000);
    assert_eq!(encode_sdhci_command(SD_CMD2_ALL_SEND_CID, SDHCI_CMD_FLAGS_R2), 0x0209);
    assert_eq!(encode_sdhci_command(SD_CMD3_SEND_RELATIVE_ADDR, SDHCI_CMD_FLAGS_R6), 0x031A);
    assert_eq!(encode_sdhci_command(SD_CMD7_SELECT_CARD, SDHCI_CMD_FLAGS_R1B), 0x071B);
    assert_eq!(encode_sdhci_command(SD_CMD8_SEND_IF_COND, SDHCI_CMD_FLAGS_R7), 0x081A);
    assert_eq!(encode_sdhci_command(SD_CMD16_SET_BLOCKLEN, SDHCI_CMD_FLAGS_R1), 0x101A);
    assert_eq!(encode_sdhci_command(SD_CMD55_APP_CMD, SDHCI_CMD_FLAGS_R1), 0x371A);
    assert_eq!(encode_sdhci_command(SD_ACMD41_SD_SEND_OP_COND, SDHCI_CMD_FLAGS_R3), 0x2902);

    let cmd17 = encode_sdhci_command(
        SD_CMD17_READ_SINGLE_BLOCK,
        SDHCI_CMD_DATA_PRESENT | SDHCI_CMD_FLAGS_R1,
    );
    let trn17 = SDHCI_TRNS_READ | SDHCI_TRNS_BLK_CNT_EN;
    assert_eq!(cmd17, 0x113A);
    assert_eq!(trn17, 0x0012);
    assert_eq!(decode_sdhci_command_index(cmd17), 17);
    assert_eq!(pack_transfer_and_command(trn17, cmd17), 0x113A_0012);

    let cmd24 = encode_sdhci_command(
        SD_CMD24_WRITE_BLOCK,
        SDHCI_CMD_DATA_PRESENT | SDHCI_CMD_FLAGS_R1,
    );
    let trn24 = SDHCI_TRNS_BLK_CNT_EN;
    assert_eq!(cmd24, 0x183A);
    assert_eq!(trn24, 0x0002);
    assert_eq!(decode_sdhci_command_index(cmd24), 24);
    assert_eq!(pack_transfer_and_command(trn24, cmd24), 0x183A_0002);
}

#[test]
fn test_m114_sdhci_from_mmio_for_test_and_passive_bar0_no_hang() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(SDHCI_BAR0_MIN_BYTES) {
        Ok(bar0) => {
            bar0.write_u16(SDHCI_REG_HOST_VERSION, 0x0001).unwrap();
            bar0.write_u32(SDHCI_REG_CAPABILITIES, 0x0578_34B4).unwrap();
            let ctrl = SdhciPciController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.spec_version(), 2);
            assert_eq!(ctrl.capabilities(), 0x0000_0000_0578_34B4);
            assert!(!ctrl.is_card_ready());
        }
        Err(err) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Deterministic passive BAR0 probe (`card_present = false`, `SW_RESET` & `INT_STATUS` never
    // auto-complete) verifying bounded `<= 2048` polling never hangs.
    let passive =
        SdhciPciController::from_simulated_for_test(0x1001, 0x0000_0003_0578_34B4, false, false)
            .unwrap();
    assert_eq!(passive.spec_version(), 2);
    assert_eq!(passive.capabilities(), 0x0000_0003_0578_34B4);
    assert!(!passive.is_card_ready());
    assert_eq!(passive.rca(), 0);
    assert_eq!(passive.last_vtd_fsts(), 0);

    let mut dummy = [0u8; 512];
    assert_eq!(passive.read_sector_512(0, &mut dummy), Err(KernReturn::IoNoDevice));
    assert_eq!(passive.write_sector_512(0, &dummy), Err(KernReturn::IoNoDevice));
}

#[test]
fn test_m114_sdhci_sdsc_and_sdhc_512b_sector_pio_roundtrip() {
    // 1. SDSC card (`CCS = 0`): byte-addressed (`CMD17/CMD24` argument = `lba * 512`).
    let sdsc =
        SdhciPciController::from_simulated_for_test(0x0001, 0x0578_34B4, true, false).unwrap();
    assert!(sdsc.is_card_ready());
    assert!(!sdsc.is_high_capacity());
    assert_eq!(sdsc.spec_version(), 2);
    assert_eq!(sdsc.rca(), SDHCI_SIM_DEFAULT_RCA);
    assert_eq!(sdsc.compute_card_arg(7), Ok(7 * 512));
    assert_eq!(sdsc.compute_card_arg(u32::MAX), Err(KernReturn::InvalidArgument));

    let mut sec_sdsc = [0u8; 512];
    for (idx, b) in sec_sdsc.iter_mut().enumerate() {
        *b = ((idx * 3 + 0x5A) & 0xFF) as u8;
    }
    sdsc.write_sector_512(7, &sec_sdsc).unwrap();
    let mut read_sdsc = [0u8; 512];
    sdsc.read_sector_512(7, &mut read_sdsc).unwrap();
    assert_eq!(read_sdsc, sec_sdsc);

    // Overflowing SDSC byte address (`u32::MAX * 512`) must reject cleanly without touching SeqLock.
    let seq_before = sdsc.telemetry_sequence();
    assert_eq!(
        sdsc.read_sector_512(u32::MAX, &mut read_sdsc),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(sdsc.telemetry_sequence(), seq_before);

    // 2. SDHC card (`CCS = 1` in `ACMD41` OCR): block-addressed (`argument = lba`, supporting > 2 GiB LBAs).
    let sdhc =
        SdhciPciController::from_simulated_for_test(0x0001, 0x0578_34B4, true, true).unwrap();
    assert!(sdhc.is_card_ready());
    assert!(sdhc.is_high_capacity());
    assert_eq!(sdhc.compute_card_arg(0x0100_0042), Ok(0x0100_0042));

    let mut sec_sdhc = [0u8; 512];
    sec_sdhc[0..24].copy_from_slice(b"RXNU-M114-SDHC-SECTOR-OK");
    sec_sdhc[510..512].copy_from_slice(&[0x55, 0xAA]);
    sdhc.write_sector_512(0x0100_0042, &sec_sdhc).unwrap();

    let mut read_sdhc = [0u8; 512];
    sdhc.read_sector_512(0x0100_0042, &mut read_sdhc).unwrap();
    assert_eq!(read_sdhc, sec_sdhc);
}

#[test]
fn test_m114_sdhci_seqlock_telemetry_sequence_parity_and_service_props() {
    let sl = SeqLock::new(SdhciTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert_eq!(raw, SdhciTelemetry::default());
    assert!(!raw.online);
    assert!(!raw.card_ready);
    assert_eq!(raw.vtd_domain_id, 23);
    assert_eq!(raw.iova_base, 0x4000_0000);

    raw.online = true;
    raw.card_ready = true;
    raw.spec_version = 2;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl =
        SdhciPciController::from_simulated_for_test(0x0001, 0x0578_34B4, true, true).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let sector_a = [0xA5u8; 512];
    ctrl.write_sector_512(0, &sector_a).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let mut out = [0u8; 512];
    ctrl.read_sector_512(0, &mut out).unwrap();
    assert_eq!(out, sector_a);
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert!(snap.card_ready);
    assert_eq!(snap.vtd_domain_id, 23);
    assert_eq!(snap.iova_base, 0x4000_0000);
    assert_eq!(snap.spec_version, 2);
    assert_eq!(snap.rca, SDHCI_SIM_DEFAULT_RCA);
    assert_eq!(snap.write_blocks, 1);
    assert_eq!(snap.read_blocks, 1);
    assert_eq!(snap.bytes_transferred, 1024);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("card_ready=1"));
    assert!(summary.contains("vtd_domain=23"));
    assert!(summary.contains("iova_base=0x40000000"));
    assert!(summary.contains("spec=v2.00"));
    assert!(summary.contains("read_blocks=1"));
    assert!(summary.contains("write_blocks=1"));
    assert!(summary.contains("bytes=1024"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), IOREG_SDHCI_CLASS);
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_SDHCI_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string(IOREG_SDHCI_CLASS))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_SDHCI_TRANSPORT))
    );
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(23)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4000_0000)));
    assert_eq!(props.get("SpecVersion"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("ReadBlocks"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("WriteBlocks"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("BytesTransferred"), Some(&OsValue::u64(1024)));
}
