use rxnu_boot_proto::{
    acpi_checksum_is_zero, parse_acpi_rsdp, parse_acpi_sdt_header, ACPI_BGRT_SIG,
    ACPI_DMAR_INTR_REMAP, ACPI_DMAR_SIG, ACPI_DMAR_TYPE_ANDD, ACPI_DMAR_TYPE_ATSR,
    ACPI_DMAR_TYPE_DRHD, ACPI_DMAR_TYPE_RHSA, ACPI_DMAR_TYPE_RMRR, ACPI_DMAR_TYPE_SATC,
    ACPI_DMAR_X2APIC_OPT_OUT, ACPI_DSDT_SIG, ACPI_FACS_SIG, ACPI_FADT_SIG, ACPI_GLOCK_OWNED,
    ACPI_GLOCK_PENDING, ACPI_HPET_SIG, ACPI_MADT_LAPIC_ENABLED, ACPI_MADT_LAPIC_ONLINE_CAPABLE,
    ACPI_MADT_PCAT_COMPAT, ACPI_MADT_SIG, ACPI_MADT_TYPE_INT_OVERRIDE, ACPI_MADT_TYPE_IO_APIC,
    ACPI_MADT_TYPE_LOCAL_APIC, ACPI_MADT_TYPE_LOCAL_APIC_NMI, ACPI_MADT_TYPE_LOCAL_APIC_OVERRIDE,
    ACPI_MADT_TYPE_LOCAL_X2APIC, ACPI_MADT_TYPE_LOCAL_X2APIC_NMI, ACPI_MADT_TYPE_NMI_SRC,
    ACPI_MCFG_SIG, ACPI_PSDT_SIG, ACPI_RSDP_REV0_SIZE, ACPI_RSDP_REV2_SIZE, ACPI_RSDP_SIG,
    ACPI_RSDT_SIG, ACPI_SDT_HEADER_SIZE, ACPI_SLIT_SIG, ACPI_SRAT_SIG, ACPI_SSDT_SIG,
    ACPI_WAET_SIG, ACPI_XSDT_SIG, BAF_8042_KEYBOARD_CONTROLLER, BAF_LEGACY_DEVICES,
    FADT2_MINUS_REVISION_ID, FADT2_REVISION_ID, PM_APPLIANCE_PC, PM_DESKTOP,
    PM_ENTERPRISE_SERVER, PM_MOBILE, PM_SOHO_SERVER, PM_UNSPECIFIED, PM_WORKSTATION,
};

fn fix_checksum(buf: &mut [u8], checksum_offset: usize) {
    buf[checksum_offset] = 0;
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[checksum_offset] = 0u8.wrapping_sub(sum);
}

#[test]
fn acpi_signatures_and_constants_match_spec() {
    assert_eq!(&ACPI_RSDP_SIG, b"RSD PTR ");
    assert_eq!(&ACPI_RSDT_SIG, b"RSDT");
    assert_eq!(&ACPI_XSDT_SIG, b"XSDT");
    assert_eq!(&ACPI_FADT_SIG, b"FACP");
    assert_eq!(&ACPI_FACS_SIG, b"FACS");
    assert_eq!(&ACPI_DSDT_SIG, b"DSDT");
    assert_eq!(&ACPI_SSDT_SIG, b"SSDT");
    assert_eq!(&ACPI_PSDT_SIG, b"PSDT");
    assert_eq!(&ACPI_MADT_SIG, b"APIC");
    assert_eq!(&ACPI_MCFG_SIG, b"MCFG");
    assert_eq!(&ACPI_HPET_SIG, b"HPET");
    assert_eq!(&ACPI_DMAR_SIG, b"DMAR");
    assert_eq!(&ACPI_BGRT_SIG, b"BGRT");
    assert_eq!(&ACPI_SRAT_SIG, b"SRAT");
    assert_eq!(&ACPI_SLIT_SIG, b"SLIT");
    assert_eq!(&ACPI_WAET_SIG, b"WAET");

    assert_eq!(ACPI_RSDP_REV0_SIZE, 20);
    assert_eq!(ACPI_RSDP_REV2_SIZE, 36);
    assert_eq!(ACPI_SDT_HEADER_SIZE, 36);
}

#[test]
fn acpi_fadt_madt_dmar_flags_match_header() {
    assert_eq!(PM_UNSPECIFIED, 0);
    assert_eq!(PM_DESKTOP, 1);
    assert_eq!(PM_MOBILE, 2);
    assert_eq!(PM_WORKSTATION, 3);
    assert_eq!(PM_ENTERPRISE_SERVER, 4);
    assert_eq!(PM_SOHO_SERVER, 5);
    assert_eq!(PM_APPLIANCE_PC, 6);
    assert_eq!(BAF_LEGACY_DEVICES, 0x0001);
    assert_eq!(BAF_8042_KEYBOARD_CONTROLLER, 0x0002);
    assert_eq!(FADT2_REVISION_ID, 3);
    assert_eq!(FADT2_MINUS_REVISION_ID, 2);
    assert_eq!(ACPI_GLOCK_PENDING, 0x01);
    assert_eq!(ACPI_GLOCK_OWNED, 0x02);

    assert_eq!(ACPI_MADT_TYPE_LOCAL_APIC, 0);
    assert_eq!(ACPI_MADT_TYPE_IO_APIC, 1);
    assert_eq!(ACPI_MADT_TYPE_INT_OVERRIDE, 2);
    assert_eq!(ACPI_MADT_TYPE_NMI_SRC, 3);
    assert_eq!(ACPI_MADT_TYPE_LOCAL_APIC_NMI, 4);
    assert_eq!(ACPI_MADT_TYPE_LOCAL_APIC_OVERRIDE, 5);
    assert_eq!(ACPI_MADT_TYPE_LOCAL_X2APIC, 9);
    assert_eq!(ACPI_MADT_TYPE_LOCAL_X2APIC_NMI, 10);
    assert_eq!(ACPI_MADT_LAPIC_ENABLED, 1);
    assert_eq!(ACPI_MADT_LAPIC_ONLINE_CAPABLE, 2);
    assert_eq!(ACPI_MADT_PCAT_COMPAT, 1);

    assert_eq!(ACPI_DMAR_TYPE_DRHD, 0);
    assert_eq!(ACPI_DMAR_TYPE_RMRR, 1);
    assert_eq!(ACPI_DMAR_TYPE_ATSR, 2);
    assert_eq!(ACPI_DMAR_TYPE_RHSA, 3);
    assert_eq!(ACPI_DMAR_TYPE_ANDD, 4);
    assert_eq!(ACPI_DMAR_TYPE_SATC, 5);
    assert_eq!(ACPI_DMAR_INTR_REMAP, 1);
    assert_eq!(ACPI_DMAR_X2APIC_OPT_OUT, 2);
}

#[test]
fn parse_rsdp_v1_valid_and_checksum_failure() {
    let mut rsdp = [0u8; ACPI_RSDP_REV0_SIZE];
    rsdp[0..8].copy_from_slice(&ACPI_RSDP_SIG);
    rsdp[9..15].copy_from_slice(b"RXNU  ");
    rsdp[15] = 0; // ACPI 1.0
    rsdp[16..20].copy_from_slice(&0x7FFE_1000u32.to_le_bytes());
    fix_checksum(&mut rsdp, 8);

    assert!(acpi_checksum_is_zero(&rsdp));
    let parsed = parse_acpi_rsdp(&rsdp).expect("valid v1 RSDP");
    assert_eq!(&parsed.oem_id, b"RXNU  ");
    assert_eq!(parsed.revision, 0);
    assert_eq!(parsed.rsdt_phys_addr, 0x7FFE_1000);
    assert_eq!(parsed.length, 20);
    assert_eq!(parsed.xsdt_phys_addr, None);

    rsdp[8] = rsdp[8].wrapping_add(1);
    assert_eq!(parse_acpi_rsdp(&rsdp), None);
}

#[test]
fn parse_rsdp_v2_valid_and_rejects_bad_extended_checksum() {
    let mut rsdp = [0u8; ACPI_RSDP_REV2_SIZE];
    rsdp[0..8].copy_from_slice(&ACPI_RSDP_SIG);
    rsdp[9..15].copy_from_slice(b"APPLE ");
    rsdp[15] = 2; // ACPI 2.0+
    rsdp[16..20].copy_from_slice(&0x7FFE_2000u32.to_le_bytes());
    fix_checksum(&mut rsdp[..20], 8);
    rsdp[20..24].copy_from_slice(&(ACPI_RSDP_REV2_SIZE as u32).to_le_bytes());
    rsdp[24..32].copy_from_slice(&0x0000_0001_2345_6000u64.to_le_bytes());
    fix_checksum(&mut rsdp, 32);

    let parsed = parse_acpi_rsdp(&rsdp).expect("valid v2 RSDP");
    assert_eq!(&parsed.oem_id, b"APPLE ");
    assert_eq!(parsed.revision, 2);
    assert_eq!(parsed.rsdt_phys_addr, 0x7FFE_2000);
    assert_eq!(parsed.length, 36);
    assert_eq!(parsed.xsdt_phys_addr, Some(0x0000_0001_2345_6000));

    // Corrupt extended checksum while leaving v1 checksum intact
    rsdp[32] = rsdp[32].wrapping_add(1);
    assert_eq!(parse_acpi_rsdp(&rsdp), None);
}

#[test]
fn parse_rsdp_rejects_bad_sig_and_short_rev2_length() {
    let mut bad_sig = [0u8; ACPI_RSDP_REV0_SIZE];
    bad_sig[0..8].copy_from_slice(b"BAD PTR ");
    fix_checksum(&mut bad_sig, 8);
    assert_eq!(parse_acpi_rsdp(&bad_sig), None);

    let mut short_len = [0u8; ACPI_RSDP_REV2_SIZE];
    short_len[0..8].copy_from_slice(&ACPI_RSDP_SIG);
    short_len[15] = 2;
    fix_checksum(&mut short_len[..20], 8);
    short_len[20..24].copy_from_slice(&28u32.to_le_bytes());
    fix_checksum(&mut short_len, 32);
    assert_eq!(parse_acpi_rsdp(&short_len), None);
}

#[test]
fn parse_acpi_sdt_header_valid_and_rejects_short() {
    let mut hdr = [0u8; ACPI_SDT_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&ACPI_XSDT_SIG);
    hdr[4..8].copy_from_slice(&60u32.to_le_bytes());
    hdr[8] = 1;
    hdr[10..16].copy_from_slice(b"RXNUOS");
    hdr[16..24].copy_from_slice(b"XSDTTBL1");
    hdr[24..28].copy_from_slice(&0x0001_0002u32.to_le_bytes());
    hdr[28..32].copy_from_slice(b"RXNC");
    hdr[32..36].copy_from_slice(&0x2026_0101u32.to_le_bytes());
    fix_checksum(&mut hdr, 9);

    let parsed = parse_acpi_sdt_header(&hdr).expect("valid SDT header");
    assert_eq!(parsed.signature, ACPI_XSDT_SIG);
    assert_eq!(parsed.length, 60);
    assert_eq!(parsed.revision, 1);
    assert_eq!(&parsed.oem_id, b"RXNUOS");
    assert_eq!(&parsed.oem_table_id, b"XSDTTBL1");
    assert_eq!(parsed.oem_revision, 0x0001_0002);
    assert_eq!(&parsed.creator_id, b"RXNC");
    assert_eq!(parsed.creator_revision, 0x2026_0101);

    assert_eq!(parse_acpi_sdt_header(&hdr[..20]), None);
    hdr[4..8].copy_from_slice(&35u32.to_le_bytes());
    assert_eq!(parse_acpi_sdt_header(&hdr), None);
}
