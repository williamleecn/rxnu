//! Wave 24 Track 3 (Phase 142): Apple TN1150 HFS+ Journal & Hot Files On-Disk Parity Tests.

use rxnu_hfsplus::*;

fn encode_journal_header(
    little_endian: bool,
    magic: u32,
    endian: u32,
    start: u64,
    end: u64,
    size: u64,
    blhdr_size: u32,
    checksum: u32,
    jhdr_size: u32,
) -> [u8; HFS_JOURNAL_HEADER_SIZE] {
    let mut buf = [0u8; HFS_JOURNAL_HEADER_SIZE];
    let put_u32 = |b: &mut [u8], off: usize, v: u32| {
        let bytes = if little_endian { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 4].copy_from_slice(&bytes);
    };
    let put_u64 = |b: &mut [u8], off: usize, v: u64| {
        let bytes = if little_endian { v.to_le_bytes() } else { v.to_be_bytes() };
        b[off..off + 8].copy_from_slice(&bytes);
    };
    put_u32(&mut buf, 0, magic);
    put_u32(&mut buf, 4, endian);
    put_u64(&mut buf, 8, start);
    put_u64(&mut buf, 16, end);
    put_u64(&mut buf, 24, size);
    put_u32(&mut buf, 32, blhdr_size);
    put_u32(&mut buf, 36, checksum);
    put_u32(&mut buf, 40, jhdr_size);
    buf
}

#[test]
fn test_wave24_journal_and_hotfile_constants() {
    assert_eq!(K_JI_JOURNAL_IN_FS_MASK, 0x0000_0001);
    assert_eq!(K_JI_JOURNAL_ON_OTHER_DEVICE_MASK, 0x0000_0002);
    assert_eq!(K_JI_JOURNAL_NEED_INIT_MASK, 0x0000_0004);

    assert_eq!(HFS_JOURNAL_HEADER_MAGIC, 0x4A4E_4C78);
    assert_eq!(&HFS_JOURNAL_HEADER_MAGIC.to_be_bytes(), b"JNLx");
    assert_eq!(HFS_JOURNAL_ENDIAN_MAGIC, 0x1234_5678);
    assert_eq!(HFS_JOURNAL_HEADER_SIZE, 44);
    assert_eq!(HFS_JOURNAL_DEFAULT_SIZE, 8 * 1024 * 1024);

    assert_eq!(HFS_HOTFILE_MAGIC, 0x4846_4320);
    assert_eq!(&HFS_HOTFILE_MAGIC.to_be_bytes(), b"HFC ");
    assert_eq!(HFS_HOTFILE_VERSION, 1);
}

#[test]
fn test_wave24_parse_journal_header_little_endian() {
    let hdr = encode_journal_header(
        true,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        4096,
        65_536,
        HFS_JOURNAL_DEFAULT_SIZE,
        4096,
        0xDEAD_BEEF,
        4096,
    );
    let parsed = parse_hfs_journal_header(&hdr).expect("valid LE journal header");
    assert_eq!(parsed, (true, 4096, 65_536, HFS_JOURNAL_DEFAULT_SIZE, 4096));
}

#[test]
fn test_wave24_parse_journal_header_big_endian() {
    let hdr = encode_journal_header(
        false,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        512,
        HFS_JOURNAL_DEFAULT_SIZE,
        HFS_JOURNAL_DEFAULT_SIZE,
        4096,
        0xCAFE_BABE,
        512,
    );
    let parsed = parse_hfs_journal_header(&hdr).expect("valid BE journal header");
    assert_eq!(
        parsed,
        (false, 512, HFS_JOURNAL_DEFAULT_SIZE, HFS_JOURNAL_DEFAULT_SIZE, 512)
    );
}

#[test]
fn test_wave24_parse_journal_header_rejects_bad_magic_endian_or_len() {
    let short = [0u8; HFS_JOURNAL_HEADER_SIZE - 1];
    assert_eq!(parse_hfs_journal_header(&short), None);

    let bad_magic = encode_journal_header(
        true,
        0x4241_4421,
        HFS_JOURNAL_ENDIAN_MAGIC,
        4096,
        8192,
        HFS_JOURNAL_DEFAULT_SIZE,
        4096,
        0,
        4096,
    );
    assert_eq!(parse_hfs_journal_header(&bad_magic), None);

    let bad_endian = encode_journal_header(
        false,
        HFS_JOURNAL_HEADER_MAGIC,
        0x8765_4321,
        4096,
        8192,
        HFS_JOURNAL_DEFAULT_SIZE,
        4096,
        0,
        4096,
    );
    assert_eq!(parse_hfs_journal_header(&bad_endian), None);

    // Mismatched magic/endian byte order must also be rejected.
    let mut mixed = encode_journal_header(
        true,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        4096,
        8192,
        HFS_JOURNAL_DEFAULT_SIZE,
        4096,
        0,
        4096,
    );
    mixed[0..4].copy_from_slice(&HFS_JOURNAL_HEADER_MAGIC.to_be_bytes());
    assert_eq!(parse_hfs_journal_header(&mixed), None);
}

#[test]
fn test_wave24_parse_journal_header_rejects_oob_bounds() {
    let zero_size = encode_journal_header(
        true,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        0,
        0,
        0,
        4096,
        0,
        4096,
    );
    assert_eq!(parse_hfs_journal_header(&zero_size), None);

    let start_eq_size = encode_journal_header(
        true,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        8192,
        8192,
        8192,
        4096,
        0,
        4096,
    );
    assert_eq!(parse_hfs_journal_header(&start_eq_size), None);

    let end_gt_size = encode_journal_header(
        false,
        HFS_JOURNAL_HEADER_MAGIC,
        HFS_JOURNAL_ENDIAN_MAGIC,
        4096,
        8193,
        8192,
        4096,
        0,
        4096,
    );
    assert_eq!(parse_hfs_journal_header(&end_gt_size), None);
}
