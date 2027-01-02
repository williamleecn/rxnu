#![forbid(unsafe_code)]

use rxnu_fat32::udf_ecma167_spec::{
    decode_osta_dstring, encode_osta_dstring, encode_udf_avdp_512, encode_udf_pvd_512,
    parse_udf_avdp, parse_udf_pvd_summary, parse_udf_tag, scan_udf_vrs, udf_crc16_itu,
    verify_udf_descriptor, UdfDescriptorTag, UdfExtentAd, TAG_AVDP, TAG_EFE, TAG_FE, TAG_FID,
    TAG_FSD, TAG_IUVD, TAG_LVD, TAG_PD, TAG_PVD, TAG_TD, TAG_USD, UDF_AVDP_SECTOR,
    UDF_SECTOR_SIZE, UDF_VRS_START_BYTE,
};

#[test]
fn vrs_scanner_detects_bea01_nsr03_tea01() {
    let mut img = vec![0u8; UDF_VRS_START_BYTE + 4 * UDF_SECTOR_SIZE];
    img[UDF_VRS_START_BYTE + 1..UDF_VRS_START_BYTE + 6].copy_from_slice(b"BEA01");
    img[UDF_VRS_START_BYTE + UDF_SECTOR_SIZE + 1..UDF_VRS_START_BYTE + UDF_SECTOR_SIZE + 6]
        .copy_from_slice(b"NSR03");
    img[UDF_VRS_START_BYTE + 2 * UDF_SECTOR_SIZE + 1..UDF_VRS_START_BYTE + 2 * UDF_SECTOR_SIZE + 6]
        .copy_from_slice(b"TEA01");

    let scan = scan_udf_vrs(&img);
    assert!(scan.is_valid_udf());
    assert!(scan.has_bea01);
    assert!(!scan.has_nsr02);
    assert!(scan.has_nsr03);
    assert!(scan.has_tea01);
    assert_eq!(scan.nsr_sector, Some(17));
}

#[test]
fn udf_tag_checksum_and_crc16_verification() {
    let payload = b"RXNU UDF 2.01 PAYLOAD";
    let hdr = UdfDescriptorTag {
        tag_id: TAG_LVD,
        desc_version: 2,
        tag_checksum: 0,
        tag_serial: 7,
        desc_crc: 0,
        desc_crc_len: 0,
        tag_location: 32,
    };
    let mut desc = hdr.encode_with_payload(payload).to_vec();
    desc.extend_from_slice(payload);

    let parsed = verify_udf_descriptor(&desc).expect("valid descriptor should verify");
    assert_eq!(parsed.tag_id, TAG_LVD);
    assert_eq!(parsed.tag_serial, 7);
    assert_eq!(parsed.desc_crc, udf_crc16_itu(payload));
    assert_eq!(parsed.desc_crc_len, payload.len() as u16);

    // Corrupt payload byte: tag checksum still passes, CRC-16 check fails.
    desc[16] ^= 0x01;
    assert!(parse_udf_tag(&desc).is_some());
    assert!(verify_udf_descriptor(&desc).is_none());

    // Corrupt tag byte: tag checksum fails.
    desc[0] ^= 0x01;
    assert!(parse_udf_tag(&desc).is_none());
}

#[test]
fn avdp_roundtrip_and_extent_ad() {
    let main_vds = UdfExtentAd {
        length: 32_768,
        location: 32,
    };
    let reserve_vds = UdfExtentAd {
        length: 32_768,
        location: 257,
    };
    let raw = encode_udf_avdp_512(main_vds, reserve_vds, UDF_AVDP_SECTOR, 1);
    let parsed = parse_udf_avdp(&raw).expect("valid AVDP should parse");
    assert_eq!(parsed.tag.tag_id, TAG_AVDP);
    assert_eq!(parsed.tag.tag_location, UDF_AVDP_SECTOR);
    assert_eq!(parsed.main_vds_extent, main_vds);
    assert_eq!(parsed.reserve_vds_extent, reserve_vds);
}

#[test]
fn osta_dstring_latin1_and_utf16be_roundtrip() {
    let ascii = encode_osta_dstring("macOS_DVD", 32).expect("ASCII dstring encodes");
    assert_eq!(ascii[0], 8);
    assert_eq!(ascii[31], 10);
    assert_eq!(decode_osta_dstring(&ascii).as_deref(), Some("macOS_DVD"));

    let unicode = "RXNU_日本語";
    let u16_enc = encode_osta_dstring(unicode, 32).expect("UTF-16BE dstring encodes");
    assert_eq!(u16_enc[0], 16);
    assert_eq!(decode_osta_dstring(&u16_enc).as_deref(), Some(unicode));

    let empty = encode_osta_dstring("", 32).expect("empty dstring encodes");
    assert_eq!(decode_osta_dstring(&empty).as_deref(), Some(""));
}

#[test]
fn pvd_summary_roundtrip_and_tag_constants() {
    let raw = encode_udf_pvd_512("RXNU_UDF", "SET_2027", 32, 3)
        .expect("valid PVD should encode");
    let pvd = parse_udf_pvd_summary(&raw).expect("valid PVD should parse");
    assert_eq!(pvd.tag.tag_id, TAG_PVD);
    assert_eq!(pvd.volume_id, "RXNU_UDF");
    assert_eq!(pvd.volume_set_id, "SET_2027");

    assert_eq!(
        [TAG_PVD, TAG_AVDP, TAG_IUVD, TAG_PD, TAG_LVD, TAG_USD, TAG_TD, TAG_FSD, TAG_FID, TAG_FE, TAG_EFE],
        [1, 2, 4, 5, 6, 7, 8, 256, 257, 261, 266]
    );
}
