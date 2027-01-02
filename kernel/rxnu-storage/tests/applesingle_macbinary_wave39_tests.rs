#![forbid(unsafe_code)]

use rxnu_storage::applesingle_macbinary_spec::{
    build_macbinary_archive, macbinary_crc16_ccitt, AppleSingleFile, CodecError, MacBinaryHeader,
    APPLESINGLE_VERSION_2, AS_ENTRY_DATA_FORK, AS_ENTRY_FILE_DATES, AS_ENTRY_FINDER_INFO,
    AS_ENTRY_REAL_NAME, AS_ENTRY_RESOURCE_FORK, MACBINARY_VERSION_II, MACBINARY_VERSION_III,
};

#[test]
fn applesingle_v2_roundtrip_all_forks_and_metadata() {
    let finder = [0x11u8; 32];
    let dates = [0x22u8; 16];
    let file = AppleSingleFile {
        version: APPLESINGLE_VERSION_2,
        filler: [0u8; 16],
        entries: vec![
            (AS_ENTRY_DATA_FORK, b"hello-data-fork".to_vec()),
            (AS_ENTRY_RESOURCE_FORK, b"rsrc-payload".to_vec()),
            (AS_ENTRY_REAL_NAME, b"ReadMe.txt".to_vec()),
            (AS_ENTRY_FILE_DATES, dates.to_vec()),
            (AS_ENTRY_FINDER_INFO, finder.to_vec()),
        ],
    };
    let wire = file.encode().unwrap();
    let decoded = AppleSingleFile::decode(&wire).unwrap();
    assert_eq!(decoded.data_fork(), Some(b"hello-data-fork".as_slice()));
    assert_eq!(decoded.resource_fork(), Some(b"rsrc-payload".as_slice()));
    assert_eq!(decoded.real_name(), Some(b"ReadMe.txt".as_slice()));
    assert_eq!(decoded.file_dates(), Some(dates.as_slice()));
    assert_eq!(decoded.finder_info(), Some(finder.as_slice()));
}

#[test]
fn applesingle_rejects_overlapping_and_oob_descriptors() {
    let file = AppleSingleFile {
        version: APPLESINGLE_VERSION_2,
        filler: [0u8; 16],
        entries: vec![
            (AS_ENTRY_DATA_FORK, vec![1u8; 16]),
            (AS_ENTRY_RESOURCE_FORK, vec![2u8; 16]),
        ],
    };
    let mut wire = file.encode().unwrap();
    // Force descriptor 2 offset to overlap descriptor 1 payload.
    let first_off = u32::from_be_bytes([wire[30], wire[31], wire[32], wire[33]]);
    wire[42..46].copy_from_slice(&(first_off + 4).to_be_bytes());
    assert_eq!(AppleSingleFile::decode(&wire), Err(CodecError::OverlappingEntries));

    // Force descriptor 2 length past EOF.
    wire[42..46].copy_from_slice(&(first_off + 16).to_be_bytes());
    wire[46..50].copy_from_slice(&999u32.to_be_bytes());
    assert_eq!(AppleSingleFile::decode(&wire), Err(CodecError::OutOfBounds));
}

#[test]
fn macbinary_iii_roundtrip_with_crc_and_128b_padding() {
    let hdr = MacBinaryHeader {
        filename: String::from("HyperCard.stack"),
        file_type: *b"STAK",
        file_creator: *b"WILD",
        finder_flags: 0x0140,
        data_fork_len: 0,
        rsrc_fork_len: 0,
        creation_date: 0xABCD_1234,
        mod_date: 0xABCD_5678,
        version: MACBINARY_VERSION_III,
        min_version: MACBINARY_VERSION_II,
        is_macbinary_iii: true,
        crc16: 0,
    };
    let data = vec![0xA5u8; 130]; // pads to 256
    let rsrc = vec![0x5Au8; 50]; // pads to 128
    let archive = build_macbinary_archive(&hdr, &data, &rsrc).unwrap();
    assert_eq!(archive.len(), 128 + 256 + 128);

    let parsed = MacBinaryHeader::decode(&archive).unwrap();
    assert_eq!(parsed.filename, "HyperCard.stack");
    assert_eq!(&parsed.file_type, b"STAK");
    assert_eq!(&parsed.file_creator, b"WILD");
    assert_eq!(parsed.finder_flags, 0x0140);
    assert!(parsed.is_macbinary_iii);
    let (df, rf) = parsed.extract_forks(&archive).unwrap();
    assert_eq!(df, data.as_slice());
    assert_eq!(rf, rsrc.as_slice());
}

#[test]
fn macbinary_rejects_bad_crc_and_invalid_name_len() {
    let hdr = MacBinaryHeader {
        filename: String::from("Note.txt"),
        file_type: *b"TEXT",
        file_creator: *b"ttxt",
        finder_flags: 0,
        data_fork_len: 10,
        rsrc_fork_len: 0,
        creation_date: 1,
        mod_date: 2,
        version: MACBINARY_VERSION_III,
        min_version: MACBINARY_VERSION_II,
        is_macbinary_iii: true,
        crc16: 0,
    };
    let mut raw = hdr.encode().unwrap();
    raw[10] ^= 0xFF;
    assert!(matches!(
        MacBinaryHeader::decode(&raw),
        Err(CodecError::CrcMismatch { .. })
    ));

    let bad = MacBinaryHeader {
        filename: String::from("x".repeat(64)),
        ..hdr
    };
    assert_eq!(bad.encode(), Err(CodecError::InvalidNameLength));
}

#[test]
fn macbinary_xmodem_crc16_ccitt_known_vector() {
    // Standard XMODEM CRC-16-CCITT check value for "123456789" is 0x31C3.
    assert_eq!(macbinary_crc16_ccitt(b"123456789"), 0x31C3);
}
