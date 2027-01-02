#![forbid(unsafe_code)]

//! Wave 39 Track 6 (Phase 274): Zero-alloc ACPI 6.5 `FPDT` & `BERT` parser tests.

use rxnu_boot_proto::acpi_fpdt_bert_boot_perf::*;

#[test]
fn parse_fpdt_extracts_host_boot_and_s3_pointers() {
    let mut tbl = [0u8; 36 + 16 + 16];
    let tbl_len = tbl.len() as u32;
    tbl[0..4].copy_from_slice(b"FPDT");
    tbl[4..8].copy_from_slice(&tbl_len.to_le_bytes());
    // HostFirmwareBootPointer (type 0, len 16, revision 1)
    tbl[36..38].copy_from_slice(&FPDT_RECORD_HOST_BOOT_PTR.to_le_bytes());
    tbl[38..40].copy_from_slice(&16u16.to_le_bytes());
    tbl[44..52].copy_from_slice(&0x7F00_1000u64.to_le_bytes());
    // S3PerformanceTablePointer (type 1, len 16)
    tbl[52..54].copy_from_slice(&FPDT_RECORD_S3_PERF_PTR.to_le_bytes());
    tbl[54..56].copy_from_slice(&16u16.to_le_bytes());
    tbl[60..68].copy_from_slice(&0x7F00_2000u64.to_le_bytes());
    write_acpi_checksum(&mut tbl);

    let ptrs = parse_fpdt_table(&tbl).unwrap();
    assert_eq!(ptrs.host_boot_perf_ptr, Some(0x7F00_1000));
    assert_eq!(ptrs.s3_perf_ptr, Some(0x7F00_2000));
}

#[test]
fn parse_fpdt_rejects_bad_checksum() {
    let mut tbl = [0u8; 36];
    tbl[0..4].copy_from_slice(b"FPDT");
    tbl[4..8].copy_from_slice(&36u32.to_le_bytes());
    write_acpi_checksum(&mut tbl);
    tbl[10] ^= 0xFF;
    assert_eq!(parse_fpdt_table(&tbl), Err(AcpiPerfError::ChecksumMismatch));
}

#[test]
fn parse_fbpt_basic_boot_perf_timestamps() {
    let mut fbpt = [0u8; 8 + FBPT_BASIC_BOOT_RECORD_SIZE];
    let fbpt_len = fbpt.len() as u32;
    fbpt[0..4].copy_from_slice(b"FBPT");
    fbpt[4..8].copy_from_slice(&fbpt_len.to_le_bytes());
    fbpt[8..10].copy_from_slice(&FBPT_BASIC_BOOT_RECORD_TYPE.to_le_bytes());
    fbpt[10] = FBPT_BASIC_BOOT_RECORD_SIZE as u8;
    fbpt[16..24].copy_from_slice(&1_000u64.to_le_bytes());
    fbpt[24..32].copy_from_slice(&2_000u64.to_le_bytes());
    fbpt[32..40].copy_from_slice(&3_500u64.to_le_bytes());
    fbpt[40..48].copy_from_slice(&5_000u64.to_le_bytes());
    fbpt[48..56].copy_from_slice(&5_400u64.to_le_bytes());

    let perf = parse_fbpt_basic_boot_perf(&fbpt).unwrap();
    assert_eq!(perf.reset_end_ns, 1_000);
    assert_eq!(perf.total_firmware_boot_ns(), 4_400);
    assert_eq!(perf.os_loader_phase_ns(), 3_000);
}

#[test]
fn parse_bert_table_validates_48_bytes() {
    let mut bert = [0u8; BERT_TABLE_SIZE];
    bert[0..4].copy_from_slice(b"BERT");
    bert[4..8].copy_from_slice(&(BERT_TABLE_SIZE as u32).to_le_bytes());
    bert[36..40].copy_from_slice(&256u32.to_le_bytes());
    bert[40..48].copy_from_slice(&0x8000_4000u64.to_le_bytes());
    write_acpi_checksum(&mut bert);

    let parsed = parse_bert_table(&bert).unwrap();
    assert_eq!(parsed.boot_error_region_length, 256);
    assert_eq!(parsed.boot_error_region_phys, 0x8000_4000);
}

#[test]
fn parse_generic_error_status_block_bitfields_and_bounds() {
    let mut region = [0u8; 36];
    let status = GESB_UNCORRECTABLE_VALID | GESB_CORRECTABLE_VALID | (3u32 << GESB_ERROR_ENTRY_COUNT_SHIFT);
    region[0..4].copy_from_slice(&status.to_le_bytes());
    region[4..8].copy_from_slice(&20u32.to_le_bytes());
    region[8..12].copy_from_slice(&16u32.to_le_bytes());
    region[12..16].copy_from_slice(&16u32.to_le_bytes());
    region[16..20].copy_from_slice(&1u32.to_le_bytes());

    let blk = parse_generic_error_status_block(&region).unwrap();
    assert!(blk.has_uncorrectable());
    assert!(blk.has_correctable());
    assert_eq!(blk.error_entry_count(), 3);
    assert_eq!(blk.error_severity, 1);

    assert_eq!(parse_generic_error_status_block(&region[..24]), Err(AcpiPerfError::OutOfBounds));
}
