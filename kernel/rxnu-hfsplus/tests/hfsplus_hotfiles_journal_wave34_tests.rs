#![forbid(unsafe_code)]

use rxnu_hfsplus::hotfiles_journal_spec::{
    calc_journal_checksum, HfsJournalHeaderWire, HotFileKeyWire, HotFilesInfoWire,
    HotFilesJournalSpecError, JournalInfoBlockWire, HFC_DEFAULT_DURATION, HFC_LOOKUPTAG, HFC_MAGIC,
    HFC_VERSION, HFS_JOURNAL_HEADER_WIRE_SIZE, HOT_FILES_INFO_WIRE_SIZE, HOT_FILE_KEY_WIRE_SIZE,
    JOURNAL_ENDIAN_MAGIC, JOURNAL_HEADER_MAGIC, JOURNAL_INFO_BLOCK_WIRE_SIZE, JOURNAL_INFO_IN_FS,
    JOURNAL_INFO_NEED_INIT, JOURNAL_INFO_OTHER_DEV,
};

#[test]
fn test_hotfiles_and_journal_constants() {
    assert_eq!(HFC_MAGIC, 0xFF28_FF26);
    assert_eq!(HFC_VERSION, 1);
    assert_eq!(HFC_DEFAULT_DURATION, 216_000);
    assert_eq!(HFC_LOOKUPTAG, 0xFFFF_FFFF);
    assert_eq!(JOURNAL_INFO_IN_FS, 0x0000_0001);
    assert_eq!(JOURNAL_INFO_OTHER_DEV, 0x0000_0002);
    assert_eq!(JOURNAL_INFO_NEED_INIT, 0x0000_0004);
    assert_eq!(JOURNAL_HEADER_MAGIC, 0x4A4E_4C78);
    assert_eq!(JOURNAL_ENDIAN_MAGIC, 0x1234_5678);
}

#[test]
fn test_hotfiles_info_wire_roundtrip_and_magic_check() {
    let info = HotFilesInfoWire {
        magic: HFC_MAGIC,
        version: HFC_VERSION,
        duration: HFC_DEFAULT_DURATION,
        timebase: 1000,
        timeleft: 2000,
        threshold: 2,
        maxfileblks: 2560,
        maxfilecnt: 5000,
    };
    let wire = info.encode_be();
    assert_eq!(wire.len(), HOT_FILES_INFO_WIRE_SIZE);
    assert_eq!(wire.len(), 32);
    assert_eq!(HotFilesInfoWire::decode_be(&wire), Ok(info));

    let mut bad = wire;
    bad[0] ^= 0xFF;
    assert_eq!(
        HotFilesInfoWire::decode_be(&bad),
        Err(HotFilesJournalSpecError::InvalidMagic)
    );
}

#[test]
fn test_hotfile_key_wire_and_temperature_ranking() {
    let k1 = HotFileKeyWire {
        fork_type: 0x00,
        temperature: 10,
        file_id: 99,
    };
    let k2 = HotFileKeyWire {
        fork_type: 0x00,
        temperature: 50,
        file_id: 12,
    };
    let k3 = HotFileKeyWire {
        fork_type: 0x00,
        temperature: 50,
        file_id: 42,
    };
    let wire = k1.encode_be();
    assert_eq!(wire.len(), HOT_FILE_KEY_WIRE_SIZE);
    assert_eq!(wire.len(), 12);
    assert_eq!(HotFileKeyWire::decode_be(&wire), Ok(k1));

    let mut bad = wire;
    bad[1] = 12;
    assert_eq!(
        HotFileKeyWire::decode_be(&bad),
        Err(HotFilesJournalSpecError::InvalidKeyLength)
    );

    let mut keys = [k3, k1, k2];
    keys.sort();
    assert_eq!(keys, [k1, k2, k3]);
}

#[test]
fn test_journal_info_block_wire_roundtrip() {
    let jib = JournalInfoBlockWire {
        flags: JOURNAL_INFO_IN_FS,
        device_signature: [1, 2, 3, 4, 5, 6, 7, 8],
        offset: 0x0010_0000,
        size: 0x0080_0000,
    };
    let wire = jib.encode_be();
    assert_eq!(wire.len(), JOURNAL_INFO_BLOCK_WIRE_SIZE);
    assert_eq!(wire.len(), 180);
    assert_eq!(JournalInfoBlockWire::decode_be(&wire), Ok(jib));
    assert_eq!(
        JournalInfoBlockWire::decode_be(&wire[..179]),
        Err(HotFilesJournalSpecError::Truncated)
    );
}

#[test]
fn test_journal_header_auto_endian_and_checksum() {
    let mut hdr = HfsJournalHeaderWire {
        magic: JOURNAL_HEADER_MAGIC,
        endian: JOURNAL_ENDIAN_MAGIC,
        start: 4096,
        end: 8192,
        size: 8 * 1024 * 1024,
        blhdr_size: 4096,
        checksum: 0,
        jhdr_size: 4096,
        sequence_num: 17,
    };

    // Little-endian with checksum.
    let mut le = hdr.encode_le();
    assert_eq!(le.len(), HFS_JOURNAL_HEADER_WIRE_SIZE);
    let cksum_le = HfsJournalHeaderWire::compute_header_checksum(&le).expect("cksum le");
    hdr.checksum = cksum_le;
    le = hdr.encode_le();
    assert!(HfsJournalHeaderWire::verify_header_checksum(&le));
    assert_eq!(HfsJournalHeaderWire::decode_auto(&le), Ok((true, hdr)));

    // Big-endian with checksum.
    hdr.checksum = 0;
    let mut be = hdr.encode_be();
    let cksum_be = HfsJournalHeaderWire::compute_header_checksum(&be).expect("cksum be");
    hdr.checksum = cksum_be;
    be = hdr.encode_be();
    assert!(HfsJournalHeaderWire::verify_header_checksum(&be));
    assert_eq!(HfsJournalHeaderWire::decode_auto(&be), Ok((false, hdr)));

    // Corrupt byte invalidates checksum.
    let mut corrupt = be;
    corrupt[10] ^= 0x01;
    assert!(!HfsJournalHeaderWire::verify_header_checksum(&corrupt));

    // Exact XNU calc_checksum check on empty slice -> !0.
    assert_eq!(calc_journal_checksum(&[]), 0xFFFF_FFFF);
}
