#![forbid(unsafe_code)]
//! Wave 32 Track 2 integration tests: ACPI 6.5 HPET, MCFG, BGRT, WAET & IOAPIC.

use rxnu_hal::acpi_hpet_mcfg_ioapic_spec::*;

fn sample_header(sig: [u8; 4], len: u32, rev: u8) -> AcpiSdtHeaderWire {
    AcpiSdtHeaderWire {
        signature: sig,
        length: len,
        revision: rev,
        checksum: 0,
        oem_id: *b"RXNUOS",
        oem_table_id: *b"DARWIN25",
        oem_revision: 1,
        creator_id: u32::from_le_bytes(*b"RXNU"),
        creator_revision: 0x0001_0000,
    }
}

#[test]
fn sdt_header_gas_and_checksum_roundtrip() {
    let mut hdr = sample_header(*b"TEST", 36, 2);
    let mut raw = hdr.encode();
    hdr.checksum = compute_acpi_checksum_byte(&raw);
    raw[ACPI_SDT_CHECKSUM_OFFSET] = hdr.checksum;
    assert!(acpi_table_checksum_valid(&raw));
    assert_eq!(AcpiSdtHeaderWire::decode(&raw).unwrap(), hdr);
    assert!(!acpi_table_checksum_valid(&[]));
    raw[12] ^= 0x01;
    assert!(!acpi_table_checksum_valid(&raw));

    for space in [ACPI_GAS_SYSTEM_MEMORY, ACPI_GAS_SYSTEM_IO, ACPI_GAS_PCI_CONFIG] {
        let gas = AcpiGasWire {
            address_space_id: space,
            register_bit_width: 64,
            register_bit_offset: 0,
            access_size: ACPI_GAS_ACCESS_QWORD,
            address: 0xFED0_0000,
        };
        let encoded = gas.encode();
        assert_eq!(encoded.len(), 12);
        assert_eq!(AcpiGasWire::decode(&encoded).unwrap(), gas);
    }
}

#[test]
fn hpet_table_mmio_offsets_and_period_conversion() {
    let table = AcpiHpetTableWire {
        header: sample_header(ACPI_HPET_SIG, ACPI_HPET_TABLE_SIZE as u32, 1),
        event_timer_block_id: 0x8086_A201, // rev=1, 3 comparators, 64-bit, legacy cap, vendor=0x8086
        base_address: AcpiGasWire {
            address_space_id: ACPI_GAS_SYSTEM_MEMORY,
            register_bit_width: 64,
            register_bit_offset: 0,
            access_size: ACPI_GAS_ACCESS_UNDEFINED,
            address: 0xFED0_0000,
        },
        hpet_number: 0,
        minimum_tick: 128,
        page_protection: 0,
    };
    let raw = table.encode();
    assert_eq!(raw.len(), 56);
    assert!(acpi_table_checksum_valid(&raw));
    let decoded = AcpiHpetTableWire::decode(&raw).unwrap();
    assert_eq!(decoded.hardware_rev_id(), 1);
    assert_eq!(decoded.comparator_count(), 3);
    assert!(decoded.counter_size_64bit());
    assert!(decoded.legacy_replacement_capable());
    assert_eq!(decoded.pci_vendor_id(), 0x8086);
    assert_eq!(decoded.base_address.address, 0xFED0_0000);
    assert_eq!(decoded.minimum_tick, 128);

    // Register offsets
    assert_eq!(HPET_REG_GCAP_ID, 0x000);
    assert_eq!(HPET_REG_GEN_CONF, 0x010);
    assert_eq!(HPET_REG_GINTR_STA, 0x020);
    assert_eq!(HPET_REG_MAIN_CNT, 0x0F0);
    assert_eq!(hpet_timer_conf_cap_off(0), 0x100);
    assert_eq!(hpet_timer_comp_val_off(0), 0x108);
    assert_eq!(hpet_timer_fsb_route_off(0), 0x110);
    assert_eq!(hpet_timer_conf_cap_off(2), 0x140);

    // Standard 10 ns (10_000_000 fs) => 100 MHz; 69.841279 ns => 14.31818 MHz
    assert_eq!(hpet_femtoseconds_to_hz(10_000_000), Some(100_000_000));
    assert_eq!(hpet_femtoseconds_to_hz(69_841_279), Some(14_318_179));
    assert_eq!(hpet_femtoseconds_to_hz(0), None);
    assert_eq!(hpet_femtoseconds_to_hz(HPET_MAX_PERIOD_FS + 1), None);
}

#[test]
fn mcfg_table_roundtrip_and_pcie_ecam_address_calc() {
    let allocs = [
        AcpiMcfgAllocationWire {
            base_address: 0xB000_0000,
            pci_segment_group: 0,
            start_bus_number: 0,
            end_bus_number: 255,
            reserved: 0,
        },
        AcpiMcfgAllocationWire {
            base_address: 0xC000_0000,
            pci_segment_group: 1,
            start_bus_number: 0x10,
            end_bus_number: 0x1F,
            reserved: 0,
        },
    ];
    let raw = encode_mcfg_table(&sample_header(ACPI_MCFG_SIG, 0, 1), &allocs);
    assert_eq!(raw.len(), 44 + 2 * 16);
    assert!(acpi_table_checksum_valid(&raw));

    let (_hdr, parsed) = parse_mcfg_table(&raw).unwrap();
    assert_eq!(parsed, allocs);

    assert_eq!(
        pcie_ecam_config_phys_addr(&parsed[0], 0, 0, 0, 0),
        Some(0xB000_0000)
    );
    assert_eq!(
        pcie_ecam_config_phys_addr(&parsed[0], 1, 2, 3, 0x104),
        Some(0xB000_0000 + (1 << 20) + (2 << 15) + (3 << 12) + 0x104)
    );
    assert_eq!(
        pcie_ecam_config_phys_addr(&parsed[1], 0x12, 5, 1, 0x40),
        Some(0xC000_0000 + (2 << 20) + (5 << 15) + (1 << 12) + 0x40)
    );
    assert_eq!(pcie_ecam_config_phys_addr(&parsed[1], 0x0F, 0, 0, 0), None);
    assert_eq!(pcie_ecam_config_phys_addr(&parsed[0], 0, 32, 0, 0), None);
    assert_eq!(pcie_ecam_config_phys_addr(&parsed[0], 0, 0, 8, 0), None);
    assert_eq!(pcie_ecam_config_phys_addr(&parsed[0], 0, 0, 0, 4096), None);

    // Reject unaligned MCFG payload
    let mut bad = raw.clone();
    bad.push(0);
    let bad_len = bad.len() as u32;
    bad[4..8].copy_from_slice(&bad_len.to_le_bytes());
    bad[ACPI_SDT_CHECKSUM_OFFSET] = compute_acpi_checksum_byte(&bad);
    assert_eq!(
        parse_mcfg_table(&bad),
        Err(AcpiSpecError::UnalignedEntries {
            payload_len: 33,
            entry_size: 16
        })
    );
}

#[test]
fn bgrt_and_waet_table_roundtrip_and_flags() {
    let bgrt = AcpiBgrtTableWire {
        header: sample_header(ACPI_BGRT_SIG, ACPI_BGRT_TABLE_SIZE as u32, 1),
        version: 1,
        status: BGRT_STATUS_VALID,
        image_type: BGRT_IMAGE_TYPE_BMP,
        image_address: 0x0000_0000_7E00_1000,
        image_offset_x: 320,
        image_offset_y: 240,
    };
    let raw_bgrt = bgrt.encode();
    assert_eq!(raw_bgrt.len(), 56);
    let dec_bgrt = AcpiBgrtTableWire::decode(&raw_bgrt).unwrap();
    assert_eq!(dec_bgrt.version, 1);
    assert_eq!(dec_bgrt.status, BGRT_STATUS_VALID);
    assert_eq!(dec_bgrt.image_type, BGRT_IMAGE_TYPE_BMP);
    assert_eq!(dec_bgrt.image_address, 0x7E00_1000);
    assert_eq!((dec_bgrt.image_offset_x, dec_bgrt.image_offset_y), (320, 240));

    let waet = AcpiWaetTableWire {
        header: sample_header(ACPI_WAET_SIG, ACPI_WAET_TABLE_SIZE as u32, 1),
        emulated_device_flags: WAET_RTC_GOOD | WAET_ACPI_PM_TIMER_GOOD,
    };
    let raw_waet = waet.encode();
    assert_eq!(raw_waet.len(), 40);
    let dec_waet = AcpiWaetTableWire::decode(&raw_waet).unwrap();
    assert!(dec_waet.rtc_good());
    assert!(dec_waet.acpi_pm_timer_good());

    let mut bad_waet = raw_waet;
    bad_waet[36] ^= 0x01;
    assert_eq!(
        AcpiWaetTableWire::decode(&bad_waet),
        Err(AcpiSpecError::InvalidChecksum)
    );
}

#[test]
fn ioapic_registers_and_redtbl_entry_lossless_roundtrip() {
    assert_eq!(IOAPIC_REG_IOREGSEL, 0x00);
    assert_eq!(IOAPIC_REG_IOWIN, 0x10);
    assert_eq!(IOAPIC_REG_ID, 0x00);
    assert_eq!(IOAPIC_REG_VER, 0x01);
    assert_eq!(IOAPIC_REG_ARB, 0x02);
    assert_eq!(ioapic_redtbl_reg_lo(0), 0x10);
    assert_eq!(ioapic_redtbl_reg_hi(0), 0x11);
    assert_eq!(ioapic_redtbl_reg_lo(23), 0x3E);
    assert_eq!(ioapic_redtbl_reg_hi(23), 0x3F);

    let entry = IoApicRedirEntry {
        vector: 0x31,
        delivery_mode: IOAPIC_DELIV_LOWEST_PRIORITY,
        dest_mode_logical: true,
        delivery_status: true,
        pin_polarity_active_low: true,
        remote_irr: true,
        trigger_mode_level: true,
        masked: true,
        destination: 0xA5,
    };
    let raw = entry.to_u64();
    assert_eq!(raw & 0xFF, 0x31);
    assert_eq!((raw >> 8) & 0x07, 0b001);
    assert_eq!((raw >> 11) & 0x3F, 0x3F);
    assert_eq!(raw >> 56, 0xA5);
    assert_eq!(IoApicRedirEntry::from_u64(raw), entry);

    let edge_irq1 = IoApicRedirEntry {
        vector: 0x21,
        delivery_mode: IOAPIC_DELIV_FIXED,
        dest_mode_logical: false,
        delivery_status: false,
        pin_polarity_active_low: false,
        remote_irr: false,
        trigger_mode_level: false,
        masked: false,
        destination: 0,
    };
    assert_eq!(edge_irq1.to_u64(), 0x21);
    assert_eq!(IoApicRedirEntry::from_u64(0x21), edge_irq1);
}
