#![forbid(unsafe_code)]

use rxnu_fat32::ntfs_mft_runlist_readonly_spec::{
    apply_usa_fixup, decode_data_runlist, parse_mft_file_record, parse_ntfs_boot_sector,
    resolve_vcn_to_lcn, NtfsDataRun, NtfsReadOnlyError, NTFS_ATTR_DATA, NTFS_ATTR_END_MARKER,
    NTFS_ATTR_FILE_NAME, NTFS_ATTR_STANDARD_INFO, NTFS_FILE_REC_FLAG_IN_USE,
};

fn build_synthetic_ntfs_pbs(clusters_per_mft_raw: i8) -> [u8; 512] {
    let mut pbs = [0u8; 512];
    pbs[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    pbs[3..11].copy_from_slice(b"NTFS    ");
    pbs[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    pbs[0x0D] = 8; // sectors per cluster -> 4096 bytes/cluster
    pbs[0x28..0x30].copy_from_slice(&2_000_000u64.to_le_bytes()); // total sectors
    pbs[0x30..0x38].copy_from_slice(&786_432u64.to_le_bytes()); // $MFT LCN
    pbs[0x38..0x40].copy_from_slice(&2u64.to_le_bytes()); // $MFTMirr LCN
    pbs[0x40] = clusters_per_mft_raw as u8;
    pbs[0x48..0x50].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
    pbs[510..512].copy_from_slice(&[0x55, 0xAA]);
    pbs
}

fn push_resident_attr(rec: &mut [u8], off: &mut usize, attr_type: u32, payload: &[u8]) {
    let total_len = (24 + payload.len() + 7) & !7;
    let a = &mut rec[*off..*off + total_len];
    a[0..4].copy_from_slice(&attr_type.to_le_bytes());
    a[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    a[8] = 0; // resident
    a[0x10..0x14].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&24u16.to_le_bytes());
    a[24..24 + payload.len()].copy_from_slice(payload);
    *off += total_len;
}

fn push_non_resident_data_attr(
    rec: &mut [u8],
    off: &mut usize,
    start_vcn: u64,
    last_vcn: u64,
    data_size: u64,
    allocated_size: u64,
    runlist: &[u8],
) {
    let total_len = (0x40 + runlist.len() + 7) & !7;
    let a = &mut rec[*off..*off + total_len];
    a[0..4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
    a[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    a[8] = 1; // non-resident
    a[0x10..0x18].copy_from_slice(&start_vcn.to_le_bytes());
    a[0x18..0x20].copy_from_slice(&last_vcn.to_le_bytes());
    a[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes());
    a[0x28..0x30].copy_from_slice(&allocated_size.to_le_bytes());
    a[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    a[0x40..0x40 + runlist.len()].copy_from_slice(runlist);
    *off += total_len;
}

fn apply_test_usa_encode(rec: &mut [u8], usn: u16) {
    let usa_off = 0x30usize;
    rec[0x04..0x06].copy_from_slice(&(usa_off as u16).to_le_bytes());
    rec[0x06..0x08].copy_from_slice(&3u16.to_le_bytes()); // USN + 2 sector tails
    rec[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
    for i in 0..2 {
        let tail = (i + 1) * 512 - 2;
        let orig = [rec[tail], rec[tail + 1]];
        rec[usa_off + (i + 1) * 2] = orig[0];
        rec[usa_off + (i + 1) * 2 + 1] = orig[1];
        rec[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
}

#[test]
fn parse_ntfs_boot_sector_negative_and_positive_mft_record_size() {
    let pbs = build_synthetic_ntfs_pbs(-10); // 2^10 = 1024 bytes
    let parsed = parse_ntfs_boot_sector(&pbs).expect("valid PBS");
    assert_eq!(parsed.bytes_per_sector, 512);
    assert_eq!(parsed.sectors_per_cluster, 8);
    assert_eq!(parsed.bytes_per_cluster, 4096);
    assert_eq!(parsed.mft_lcn, 786_432);
    assert_eq!(parsed.mft_record_size_bytes, 1024);
    assert_eq!(parsed.volume_serial_number, 0x0123_4567_89AB_CDEF);

    let pbs_pos = build_synthetic_ntfs_pbs(2); // 2 * 4096 = 8192 bytes
    let parsed_pos = parse_ntfs_boot_sector(&pbs_pos).expect("positive clusters");
    assert_eq!(parsed_pos.mft_record_size_bytes, 8192);
}

#[test]
fn reject_invalid_ntfs_boot_sector_fields() {
    let mut bad_oem = build_synthetic_ntfs_pbs(-10);
    bad_oem[3..11].copy_from_slice(b"MSDOS5.0");
    assert_eq!(
        parse_ntfs_boot_sector(&bad_oem),
        Err(NtfsReadOnlyError::InvalidOemId)
    );

    let mut bad_sig = build_synthetic_ntfs_pbs(-10);
    bad_sig[511] = 0x00;
    assert_eq!(
        parse_ntfs_boot_sector(&bad_sig),
        Err(NtfsReadOnlyError::InvalidBootSignature)
    );

    let bad_mft = build_synthetic_ntfs_pbs(-3);
    assert_eq!(
        parse_ntfs_boot_sector(&bad_mft),
        Err(NtfsReadOnlyError::InvalidMftRecordSize(-3))
    );
}

#[test]
fn usa_fixup_restores_original_sector_tails_and_rejects_torn_write() {
    let mut rec = [0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[510..512].copy_from_slice(&[0xAB, 0xCD]);
    rec[1022..1024].copy_from_slice(&[0x12, 0x34]);
    apply_test_usa_encode(&mut rec, 0x0042);

    assert_eq!(rec[510..512], 0x0042u16.to_le_bytes());
    let usn = apply_usa_fixup(&mut rec, 512).expect("fixup succeeds");
    assert_eq!(usn, 0x0042);
    assert_eq!(rec[510..512], [0xAB, 0xCD]);
    assert_eq!(rec[1022..1024], [0x12, 0x34]);

    // Torn write on sector 1.
    let mut torn = [0u8; 1024];
    torn[0..4].copy_from_slice(b"FILE");
    apply_test_usa_encode(&mut torn, 0x0042);
    torn[1022] ^= 0xFF;
    assert!(matches!(
        apply_usa_fixup(&mut torn, 512),
        Err(NtfsReadOnlyError::UsaFixupMismatch {
            sector_index: 1,
            expected: 0x0042,
            ..
        })
    ));
}

#[test]
fn decode_non_resident_data_runlist_positive_negative_and_sparse() {
    // Run 1: header 0x21 (len=1, off=2), count=4, delta=+0x0100 (256) -> LCN 256..260
    // Run 2: header 0x01 (len=1, off=0), count=3 -> sparse hole (VCN 4..7)
    // Run 3: header 0x11 (len=1, off=1), count=2, delta=-0x10 (-16) -> LCN 240..242
    // End: 0x00
    let runlist = [0x21, 0x04, 0x00, 0x01, 0x01, 0x03, 0x11, 0x02, 0xF0, 0x00];
    let runs = decode_data_runlist(&runlist).expect("valid runlist");
    assert_eq!(
        runs,
        vec![
            NtfsDataRun {
                vcn_start: 0,
                cluster_count: 4,
                lcn_start: Some(256),
            },
            NtfsDataRun {
                vcn_start: 4,
                cluster_count: 3,
                lcn_start: None,
            },
            NtfsDataRun {
                vcn_start: 7,
                cluster_count: 2,
                lcn_start: Some(240),
            },
        ]
    );

    assert_eq!(resolve_vcn_to_lcn(&runs, 0), Some(Some(256)));
    assert_eq!(resolve_vcn_to_lcn(&runs, 3), Some(Some(259)));
    assert_eq!(resolve_vcn_to_lcn(&runs, 5), Some(None));
    assert_eq!(resolve_vcn_to_lcn(&runs, 8), Some(Some(241)));
    assert_eq!(resolve_vcn_to_lcn(&runs, 9), None);
}

#[test]
fn parse_mft_file0_record_with_stdinfo_utf16_filename_and_non_resident_data() {
    let mut rec = [0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[0x10..0x12].copy_from_slice(&1u16.to_le_bytes()); // sequence number
    rec[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // hard link count
    let first_attr = 0x38usize;
    rec[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
    rec[0x16..0x18].copy_from_slice(&NTFS_FILE_REC_FLAG_IN_USE.to_le_bytes());

    let mut off = first_attr;
    let mut si = [0u8; 48];
    si[0..8].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
    si[0x20..0x24].copy_from_slice(&0x20u32.to_le_bytes()); // archive
    push_resident_attr(&mut rec, &mut off, NTFS_ATTR_STANDARD_INFO, &si);

    let name_utf16: Vec<u8> = "$MFT"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let mut fn_buf = vec![0u8; 0x42 + name_utf16.len()];
    fn_buf[0..8].copy_from_slice(&5u64.to_le_bytes()); // root dir parent ref
    fn_buf[0x40] = 4; // "$MFT" len in chars
    fn_buf[0x41] = 3; // Win32+DOS namespace
    fn_buf[0x42..].copy_from_slice(&name_utf16);
    push_resident_attr(&mut rec, &mut off, NTFS_ATTR_FILE_NAME, &fn_buf);

    let runlist = [0x31, 0x10, 0x00, 0x00, 0x0C, 0x00]; // 16 clusters at LCN 0x0C0000
    push_non_resident_data_attr(&mut rec, &mut off, 0, 15, 65_536, 65_536, &runlist);
    rec[off..off + 4].copy_from_slice(&NTFS_ATTR_END_MARKER.to_le_bytes());
    apply_test_usa_encode(&mut rec, 0x0007);

    let parsed = parse_mft_file_record(&rec, 512).expect("parse FILE0");
    assert_eq!(parsed.usa_usn, 0x0007);
    assert_eq!(parsed.flags, NTFS_FILE_REC_FLAG_IN_USE);
    assert_eq!(parsed.standard_info.unwrap().file_attributes, 0x20);
    assert_eq!(parsed.file_names[0].name, "$MFT");
    assert_eq!(parsed.data_attrs.len(), 1);
    assert!(parsed.data_attrs[0].is_non_resident);
    assert_eq!(parsed.data_attrs[0].data_size, 65_536);
    assert_eq!(parsed.data_attrs[0].runs[0].lcn_start, Some(0x0C_0000));
}

#[test]
fn parse_resident_data_attr_and_reject_runlist_negative_lcn_underflow() {
    let mut rec = [0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    let first_attr = 0x38usize;
    rec[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
    let mut off = first_attr;
    push_resident_attr(&mut rec, &mut off, NTFS_ATTR_DATA, b"Bootcamp NTFS OK");
    rec[off..off + 4].copy_from_slice(&NTFS_ATTR_END_MARKER.to_le_bytes());
    apply_test_usa_encode(&mut rec, 0x0009);

    let parsed = parse_mft_file_record(&rec, 512).expect("resident DATA");
    assert!(!parsed.data_attrs[0].is_non_resident);
    assert_eq!(parsed.data_attrs[0].resident_bytes, b"Bootcamp NTFS OK");

    // Negative delta from LCN 0 must fail with RunlistLcnOverflow.
    assert_eq!(
        decode_data_runlist(&[0x11, 0x01, 0xFF, 0x00]),
        Err(NtfsReadOnlyError::RunlistLcnOverflow)
    );
}
