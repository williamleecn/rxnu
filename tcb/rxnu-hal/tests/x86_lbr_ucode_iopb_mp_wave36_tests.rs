#![forbid(unsafe_code)]

use rxnu_hal::x86_lbr_ucode_iopb_mp_events_darwin25::*;
use rxnu_hal::HalError;

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn finalize_checksum(buf: &mut [u8]) {
    write_u32(buf, 16, 0);
    let mut sum = 0u32;
    for chunk in buf.chunks_exact(4) {
        sum = sum.wrapping_add(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    write_u32(buf, 16, 0u32.wrapping_sub(sum));
}

#[test]
fn lbr_info_record_roundtrip_and_canonical_rip() {
    assert_eq!(LBR_MAGIC, 0x5352_424C);
    assert_eq!(LAST_BRANCH_MAX_COUNT, 32);
    assert_eq!(MSR_IA32_LBR_CTL, 0x14CE);
    assert_eq!(MSR_IA32_LBR_DEPTH, 0x14CF);
    assert_eq!(MSR_IA32_LBR_INFO_0, 0x1200);

    let rec = ArchLbrInfoRecord {
        mispred: true,
        in_tsx: true,
        tsx_abort: false,
        cy_cnt_valid: true,
        br_type: 0x0A,
        cycle_count: 0x1234,
    };
    let raw = rec.to_u64();
    assert_eq!(ArchLbrInfoRecord::from_u64(raw), rec);
    assert_eq!(
        lbr_sign_extend_from_rip(0x0000_FFFF_8000_1000),
        0xFFFF_FFFF_8000_1000
    );
    assert_eq!(
        lbr_sign_extend_from_rip(0xF000_0000_4000_2000),
        0x0000_0000_4000_2000
    );
}

#[test]
fn ucode_default_sizes_and_checksum_verification() {
    assert_eq!(IA32_BIOS_UPDT_TRIG, 0x79);
    assert_eq!(IA32_BIOS_SIGN_ID, 0x8B);

    let mut blob = [0u8; INTEL_UCODE_DEFAULT_TOTAL_SIZE];
    write_u32(&mut blob, 0, 1); // header_version
    write_u32(&mut blob, 4, 0x0000_00F4); // update_revision
    write_u32(&mut blob, 8, 0x0415_2025); // date_bcd
    write_u32(&mut blob, 12, 0x0009_06EA); // processor_sig
    write_u32(&mut blob, 20, 1); // loader_revision
    write_u32(&mut blob, 24, 0x22); // processor_flags (platforms 1 and 5)
    // data_size = 0 -> 2000, total_size = 0 -> 2048
    write_u32(&mut blob, 48, 0xDEAD_BEEF);
    finalize_checksum(&mut blob);

    let hdr = verify_intel_microcode_blob(&blob).expect("valid default-size ucode");
    assert_eq!(hdr.effective_data_size(), 2000);
    assert_eq!(hdr.effective_total_size(), 2048);
    assert_eq!(hdr.processor_sig, 0x0009_06EA);
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x0009_06EA, 5), Ok(true));
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x0009_06EA, 0), Ok(false));

    blob[100] ^= 0x01;
    assert_eq!(verify_intel_microcode_blob(&blob), Err(HalError::InvalidArgument));
}

#[test]
fn ucode_extended_signature_table_matching() {
    let data_sz = 16usize;
    let total_sz = 48 + data_sz + 20 + 12 * 2;
    let mut blob = [0u8; 48 + 16 + 20 + 24];
    write_u32(&mut blob, 0, 1);
    write_u32(&mut blob, 12, 0x0008_06E9);
    write_u32(&mut blob, 20, 1);
    write_u32(&mut blob, 24, 0x01); // platform 0 only
    write_u32(&mut blob, 28, data_sz as u32);
    write_u32(&mut blob, 32, total_sz as u32);

    let ext = 48 + data_sz;
    write_u32(&mut blob, ext, 2); // 2 extended signatures
    // entry 0
    write_u32(&mut blob, ext + 20, 0x0009_06EC);
    write_u32(&mut blob, ext + 24, 0x04); // platform 2
    // entry 1
    write_u32(&mut blob, ext + 32, 0x000A_0652);
    write_u32(&mut blob, ext + 36, 0x80); // platform 7
    finalize_checksum(&mut blob);

    let hdr = verify_intel_microcode_blob(&blob).expect("valid ext-sig ucode");
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x0008_06E9, 0), Ok(true));
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x0009_06EC, 2), Ok(true));
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x000A_0652, 7), Ok(true));
    assert_eq!(microcode_matches_cpu(&blob, &hdr, 0x000A_0652, 6), Ok(false));
}

#[test]
fn ucode_rejects_short_or_bad_version() {
    assert_eq!(verify_intel_microcode_blob(&[0u8; 47]), Err(HalError::OutOfBounds));
    let mut bad_ver = [0u8; 48];
    write_u32(&mut bad_ver, 0, 2);
    write_u32(&mut bad_ver, 20, 1);
    assert_eq!(verify_intel_microcode_blob(&bad_ver), Err(HalError::InvalidArgument));
}

#[test]
fn iopb_cross_boundary_and_barrier_checks() {
    let mut iopb = IopbBitmap::new_all_denied();
    assert_eq!(iopb.bitmap.len(), 8192);
    assert_eq!(iopb.barrier, 0xFF);
    assert!(!iopb.iopb_is_port_allowed_width(0x80, 1));
    assert!(!iopb.iopb_is_port_allowed_width(0x80, 3)); // invalid width

    // Allow ports 7..=10 spanning byte 0 -> byte 1 boundary.
    for p in 7u16..=10 {
        iopb.iopb_allow_port(p);
    }
    assert!(iopb.iopb_is_port_allowed_width(7, 4));
    assert!(iopb.iopb_is_port_allowed_width(7, 2));
    assert!(!iopb.iopb_is_port_allowed_width(6, 2));

    iopb.iopb_deny_port(9);
    assert!(!iopb.iopb_is_port_allowed_width(7, 4));
    assert!(iopb.iopb_is_port_allowed_width(7, 2));

    // Port 0xFFFF: 1-byte allowed if cleared, 2-byte rejected (out of range).
    iopb.iopb_allow_port(0xFFFF);
    assert!(iopb.iopb_is_port_allowed_width(0xFFFF, 1));
    assert!(!iopb.iopb_is_port_allowed_width(0xFFFF, 2));
}

#[test]
fn mp_events_postcode_and_diagnostics_constants() {
    assert_eq!(MP_TLB_FLUSH, 0);
    assert_eq!(MP_KDP, 1);
    assert_eq!(MP_AST, 3);
    assert_eq!(MP_MAINTENANCE, 8);
    assert_eq!(MP_LAST, 9);
    assert_eq!(MpSyncMode::Sync as u32, 0);
    assert_eq!(MpSyncMode::Async as u32, 1);
    assert_eq!(MpSyncMode::NoSync as u32, 2);

    assert_eq!(POSTPORT, 0x80);
    assert_eq!(PSTART_ENTRY, 0xFF);
    assert_eq!(PANIC_DOUBLE_FAULT, 0xDF);
    assert_eq!(PANIC_MACHINE_CHECK, 0xDC);
    assert_eq!(CPU_DESC_LOAD_EXIT, 0xB7);

    assert_eq!(DIAG_SCNUM, 0x0000_6000);
    assert_eq!(DG_ADJ_TB, 0);
    assert_eq!(DG_BIND, 18);
    assert_eq!(DG_ACNTG, 20);
    assert_eq!(DG_PERM_CHECK, 26);
    assert_eq!(ENA_EXP_TRACE, 0x01);
    assert_eq!(ENA_NOTIFY_EM, 0x80);
}
