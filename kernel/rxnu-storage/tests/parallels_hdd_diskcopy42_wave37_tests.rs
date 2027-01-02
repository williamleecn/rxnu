#![forbid(unsafe_code)]

use rxnu_storage::parallels_hdd_diskcopy42_spec::{
    build_dc42_image, dc42_checksum, encode_parallels_header_64, parse_parallels_header_64,
    resolve_parallels_lba, verify_dc42_image, ParallelsHeader, ParallelsSectorMapping,
    DC42_FORMAT_GCR_800K, DC42_FORMAT_MFM_1440K, DC42_FORMAT_MFM_720K, DC42_HEADER_SIZE,
    DC42_PRIVATE_WORD, PARALLELS_IN_USE_MAGIC, PARALLELS_MAGIC_EXT, PARALLELS_MAGIC_V2,
    PARALLELS_VERSION_2,
};

fn sample_parallels(magic: [u8; 16], data_off: u32) -> ParallelsHeader {
    ParallelsHeader {
        magic,
        version: PARALLELS_VERSION_2,
        heads: 16,
        cylinders: 64,
        tracks: 2048, // 1 MiB cluster in 512B sectors
        bat_entries: 4,
        nb_sectors: 4 * 2048,
        in_use: PARALLELS_IN_USE_MAGIC,
        data_off,
    }
}

#[test]
fn parallels_v2_and_ext_header_roundtrip() {
    for (magic, data_off) in [(PARALLELS_MAGIC_V2, 0), (PARALLELS_MAGIC_EXT, 64)] {
        let hdr = sample_parallels(magic, data_off);
        let raw = encode_parallels_header_64(&hdr).expect("valid Parallels header");
        let parsed = parse_parallels_header_64(&raw).expect("Parallels header parses");
        assert_eq!(parsed, hdr);
        assert_eq!(parsed.is_extended_magic(), magic == PARALLELS_MAGIC_EXT);
    }
}

#[test]
fn parallels_header_rejects_bad_magic_version_or_tracks() {
    let mut bad_magic = sample_parallels(PARALLELS_MAGIC_V2, 0);
    bad_magic.magic = *b"InvalidMagic1234";
    assert!(encode_parallels_header_64(&bad_magic).is_none());

    let mut bad_ver = sample_parallels(PARALLELS_MAGIC_V2, 0);
    bad_ver.version = 1;
    assert!(encode_parallels_header_64(&bad_ver).is_none());

    let mut bad_tracks = sample_parallels(PARALLELS_MAGIC_V2, 0);
    bad_tracks.tracks = 0;
    assert!(encode_parallels_header_64(&bad_tracks).is_none());
}

#[test]
fn parallels_bat_resolution_v2_and_ext() {
    let v2 = sample_parallels(PARALLELS_MAGIC_V2, 0);
    let bat_v2 = [0u32, 4096, 0, 8192];
    assert_eq!(
        resolve_parallels_lba(&v2, &bat_v2, 10),
        Some(ParallelsSectorMapping::SparseZero)
    );
    assert_eq!(
        resolve_parallels_lba(&v2, &bat_v2, 2048 + 3),
        Some(ParallelsSectorMapping::Allocated {
            host_byte_offset: (4096 + 3) * 512,
        })
    );

    let ext = sample_parallels(PARALLELS_MAGIC_EXT, 64);
    let bat_ext = [0u32, 2, 0, 1];
    assert_eq!(
        resolve_parallels_lba(&ext, &bat_ext, 2048 + 5),
        Some(ParallelsSectorMapping::Allocated {
            host_byte_offset: (64 + 2 * 2048 + 5) * 512,
        })
    );
    assert_eq!(resolve_parallels_lba(&ext, &bat_ext, ext.nb_sectors), None);
}

#[test]
fn diskcopy42_build_verify_roundtrip_with_tags() {
    let data = vec![0xA5u8; 512];
    let tags = vec![0x12u8; 12];
    let img = build_dc42_image("System 7.5 Boot", 3, DC42_FORMAT_MFM_1440K, &data, &tags)
        .expect("valid DC42 image");
    assert_eq!(img.len(), DC42_HEADER_SIZE + data.len() + tags.len());

    let hdr = verify_dc42_image(&img).expect("DC42 checksums verify");
    assert_eq!(hdr.volume_name_str(), "System 7.5 Boot");
    assert_eq!(hdr.private_word, DC42_PRIVATE_WORD);
    assert_eq!(hdr.data_size, 512);
    assert_eq!(hdr.tag_size, 12);
    assert_eq!(hdr.data_checksum, dc42_checksum(&data));
    assert_eq!(hdr.tag_checksum, dc42_checksum(&tags));
    assert_eq!([DC42_FORMAT_MFM_720K, DC42_FORMAT_GCR_800K, DC42_FORMAT_MFM_1440K], [0x12, 0x22, 0x24]);
}

#[test]
fn diskcopy42_rejects_corrupted_data_tag_or_private_word() {
    let data = vec![0x5Au8; 512];
    let tags = vec![0x33u8; 12];
    let mut img = build_dc42_image("CorruptTest", 1, DC42_FORMAT_GCR_800K, &data, &tags).unwrap();

    // Corrupt data payload.
    img[DC42_HEADER_SIZE + 10] ^= 0x01;
    assert!(verify_dc42_image(&img).is_none());
    img[DC42_HEADER_SIZE + 10] ^= 0x01;

    // Corrupt tag payload.
    let last = img.len() - 1;
    img[last] ^= 0x01;
    assert!(verify_dc42_image(&img).is_none());
    img[last] ^= 0x01;

    // Corrupt private word.
    img[82] = 0x02;
    assert!(verify_dc42_image(&img).is_none());
}
