#![forbid(unsafe_code)]

use rxnu_storage::apple_sparseimage_sparsebundle_spec::{
    encode_sparseimage_header_4k, parse_sparsebundle_info_xml, parse_sparseimage_header_4k,
    parse_sparseimage_inline_band_map, resolve_sparsebundle_lba, resolve_sparseimage_lba,
    SparseBandMapping, SparseBundleInfoSpec, SparseImageHeaderWire, APPLE_SPARSEIMAGE_HEADER_SIZE,
    APPLE_SPARSEIMAGE_MAGIC, APPLE_SPARSEIMAGE_VERSION_3, SPARSEBUNDLE_BUNDLE_TYPE,
    SPARSEBUNDLE_DEFAULT_BAND_SIZE, SPARSEBUNDLE_PACKAGE_TYPE,
};

fn sample_sparseimage_hdr() -> SparseImageHeaderWire {
    SparseImageHeaderWire {
        magic: APPLE_SPARSEIMAGE_MAGIC,
        version: APPLE_SPARSEIMAGE_VERSION_3,
        sectors_per_band: 2048, // 1 MiB bands
        flags: 0,
        total_sectors_low32: 16_384,
        next_header_offset: 0,
        total_sectors_64: 16_384,
    }
}

#[test]
fn sparseimage_header_and_band_map_roundtrip() {
    let hdr = sample_sparseimage_hdr();
    let band_map = [0u32, 2, 1, 0, 3];
    let wire = encode_sparseimage_header_4k(&hdr, &band_map).expect("valid sparseimage header");
    assert_eq!(&wire[0..4], b"sprs");
    assert_eq!(wire.len(), APPLE_SPARSEIMAGE_HEADER_SIZE);

    let parsed = parse_sparseimage_header_4k(&wire).expect("header should parse");
    assert_eq!(parsed, hdr);
    assert_eq!(parsed.effective_total_sectors(), 16_384);
    assert_eq!(parsed.band_size_bytes(), Some(1024 * 1024));

    let parsed_map =
        parse_sparseimage_inline_band_map(&wire, band_map.len()).expect("band map parses");
    assert_eq!(parsed_map, band_map);
}

#[test]
fn sparseimage_rejects_bad_magic_version_and_spb() {
    let mut bad_magic = sample_sparseimage_hdr();
    bad_magic.magic = 0xDEAD_BEEF;
    assert!(encode_sparseimage_header_4k(&bad_magic, &[]).is_none());

    let mut bad_ver = sample_sparseimage_hdr();
    bad_ver.version = 2;
    assert!(encode_sparseimage_header_4k(&bad_ver, &[]).is_none());

    let mut bad_spb = sample_sparseimage_hdr();
    bad_spb.sectors_per_band = 300; // not power of two
    assert!(encode_sparseimage_header_4k(&bad_spb, &[]).is_none());
}

#[test]
fn sparseimage_lba_resolution_sparse_and_allocated() {
    let hdr = sample_sparseimage_hdr(); // 2048 sectors = 1 MiB per band
    let band_map = [0u32, 2, 1];

    // Band 0 is unallocated.
    assert_eq!(
        resolve_sparseimage_lba(&hdr, &band_map, 10),
        Some(SparseBandMapping::UnallocatedZero)
    );
    // Band 1 -> physical band k=2 -> 4096 + 1 MiB + 3 * 512.
    assert_eq!(
        resolve_sparseimage_lba(&hdr, &band_map, 2048 + 3),
        Some(SparseBandMapping::Allocated {
            host_byte_offset: 4096 + 1024 * 1024 + 3 * 512,
        })
    );
    // Band 2 -> physical band k=1 -> 4096 + 0 + 0.
    assert_eq!(
        resolve_sparseimage_lba(&hdr, &band_map, 4096),
        Some(SparseBandMapping::Allocated {
            host_byte_offset: 4096,
        })
    );
    // Beyond band_map length.
    assert_eq!(resolve_sparseimage_lba(&hdr, &band_map, 8192), None);
}

#[test]
fn sparsebundle_info_xml_parses_geometry() {
    let xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<!DOCTYPE",
        " plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">",
        "<plist version=\"1.0\"><dict>",
        "<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>",
        "<key>CFBundlePackageType</key><string>BNDL</string>",
        "<key>band-size</key><integer>8388608</integer>",
        "<key>diskimage-bundle-type</key><string>com.apple.diskimage.sparsebundle</string>",
        "<key>size</key><integer>2147483648</integer>",
        "</dict></plist>"
    );
    let spec = parse_sparsebundle_info_xml(xml).expect("valid sparsebundle Info.plist");
    assert_eq!(SPARSEBUNDLE_PACKAGE_TYPE, "BNDL");
    assert_eq!(SPARSEBUNDLE_BUNDLE_TYPE, "com.apple.diskimage.sparsebundle");
    assert_eq!(spec.band_size_bytes, SPARSEBUNDLE_DEFAULT_BAND_SIZE);
    assert_eq!(spec.total_size_bytes, 2_147_483_648);
}

#[test]
fn sparsebundle_band_paths_use_lowercase_hex_no_leading_zeros() {
    let spec = SparseBundleInfoSpec {
        band_size_bytes: 8 * 1024 * 1024, // 16384 sectors per band
        total_size_bytes: 256 * 8 * 1024 * 1024,
    };

    let b0 = resolve_sparsebundle_lba(&spec, 0).unwrap();
    assert_eq!(b0.band_index, 0);
    assert_eq!(b0.band_rel_path, "bands/0");
    assert_eq!(b0.byte_offset_in_band, 0);
    assert_eq!(b0.max_contiguous_bytes_in_band, 8 * 1024 * 1024);

    let b10 = resolve_sparsebundle_lba(&spec, 10 * 16_384 + 2).unwrap();
    assert_eq!(b10.band_index, 10);
    assert_eq!(b10.band_rel_path, "bands/a");
    assert_eq!(b10.byte_offset_in_band, 1024);

    let b255 = resolve_sparsebundle_lba(&spec, 255 * 16_384).unwrap();
    assert_eq!(b255.band_index, 255);
    assert_eq!(b255.band_rel_path, "bands/ff");

    // Out-of-bounds LBA returns None.
    assert!(resolve_sparsebundle_lba(&spec, 256 * 16_384).is_none());
}
