use rxnu_hal::time::*;

#[test]
fn test_commpage_nt_scale_2ghz() {
    let scale = compute_nt_scale(2_000_000_000);
    assert_eq!(scale, 0x8000_0000);
    let ns = ((2_000_000_000u128 * (scale as u128)) >> 32) as u64;
    assert_eq!(ns, 1_000_000_000);
}

#[test]
fn test_rtc_to_unix_epoch_exact_reference_dates() {
    let epoch0 = RtcDateTime {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(rtc_to_unix_epoch(&epoch0), 0);

    let y2026 = RtcDateTime {
        year: 2026,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(rtc_to_unix_epoch(&y2026), 1_767_225_600);
}

#[test]
fn test_parse_fadt_bytes_q35() {
    let mut buf = [0u8; 132];
    buf[0..4].copy_from_slice(b"FACP");
    buf[4..8].copy_from_slice(&132u32.to_le_bytes());
    buf[8] = 3;
    buf[46..48].copy_from_slice(&9u16.to_le_bytes());
    buf[64..68].copy_from_slice(&0x0604u32.to_le_bytes());
    buf[76..80].copy_from_slice(&0x0608u32.to_le_bytes());
    buf[108] = 0x32;
    buf[116] = 1; // System I/O space
    buf[120..128].copy_from_slice(&0x0CF9u64.to_le_bytes());
    buf[128] = 0x06;

    let fadt = parse_fadt_bytes(&buf).unwrap();
    assert_eq!(fadt.sci_int, 9);
    assert_eq!(fadt.pm1a_cnt_blk, 0x0604);
    assert_eq!(fadt.pm_tmr_blk, 0x0608);
    assert_eq!(fadt.century_reg, 0x32);
    assert_eq!(fadt.reset_io_port, 0x0CF9);
    assert_eq!(fadt.reset_value, 0x06);
}

#[test]
fn test_register_boot_acpi_rsdp_caches_nonzero_address() {
    register_boot_acpi_rsdp(0x7FB7_E014);
    assert_eq!(boot_acpi_rsdp_phys(), 0x7FB7_E014);
    register_boot_acpi_rsdp(0);
    assert_eq!(boot_acpi_rsdp_phys(), 0x7FB7_E014);
}
