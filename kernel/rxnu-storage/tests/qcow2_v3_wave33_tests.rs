#![forbid(unsafe_code)]

use rxnu_storage::qcow2_v3_spec::{
    decode_l2_entry, encode_compressed_l2_entry, encode_qcow2_header, parse_qcow2_header,
    resolve_guest_offset_via_l1_l2, standard_host_byte_offset, Qcow2ClusterMapping,
    Qcow2HeaderWire, L2_STD_ZERO_FLAG, OFLAG_COPIED, QCOW2_COMP_ZSTD, QCOW2_CRYPT_NONE,
    QCOW2_INCOMPAT_COMPRESSION, QCOW2_INCOMPAT_DIRTY, QCOW2_MAGIC, QCOW2_VERSION_2,
    QCOW2_VERSION_3,
};

fn sample_v3_header() -> Qcow2HeaderWire {
    Qcow2HeaderWire {
        magic: QCOW2_MAGIC,
        version: QCOW2_VERSION_3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: 16, // 64 KiB
        size: 16 * 1024 * 1024,
        crypt_method: QCOW2_CRYPT_NONE,
        l1_size: 4,
        l1_table_offset: 0x3_0000,
        refcount_table_offset: 0x1_0000,
        refcount_table_clusters: 1,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: QCOW2_INCOMPAT_DIRTY | QCOW2_INCOMPAT_COMPRESSION,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: 112,
        compression_type: QCOW2_COMP_ZSTD,
    }
}

#[test]
fn qcow2_v3_header_roundtrip_and_compression_type() {
    let hdr = sample_v3_header();
    assert!(hdr.is_valid());
    let wire = encode_qcow2_header(&hdr).expect("valid v3 header should encode");
    assert_eq!(wire.len(), 112);
    assert_eq!(&wire[0..4], b"QFI\xfb");
    assert_eq!(wire[104], QCOW2_COMP_ZSTD);

    let parsed = parse_qcow2_header(&wire).expect("valid v3 header should parse");
    assert_eq!(parsed, hdr);
    assert_eq!(parsed.cluster_size(), 65_536);
    assert_eq!(parsed.l2_entries_per_cluster(), 8192);
}

#[test]
fn qcow2_v2_header_roundtrip_and_defaults() {
    let mut hdr = sample_v3_header();
    hdr.version = QCOW2_VERSION_2;
    hdr.incompatible_features = 0;
    hdr.compatible_features = 0;
    hdr.autoclear_features = 0;
    hdr.header_length = 72;
    hdr.compression_type = 0;

    let wire = encode_qcow2_header(&hdr).expect("valid v2 header should encode");
    assert_eq!(wire.len(), 72);
    let parsed = parse_qcow2_header(&wire).expect("valid v2 header should parse");
    assert_eq!(parsed.version, QCOW2_VERSION_2);
    assert_eq!(parsed.refcount_order, 4);
    assert_eq!(parsed.header_length, 72);
}

#[test]
fn qcow2_header_rejects_invalid_fields() {
    let mut bad_magic = sample_v3_header();
    bad_magic.magic = 0x1234_5678;
    assert!(encode_qcow2_header(&bad_magic).is_none());

    let mut bad_bits = sample_v3_header();
    bad_bits.cluster_bits = 8;
    assert!(encode_qcow2_header(&bad_bits).is_none());
    bad_bits.cluster_bits = 22;
    assert!(encode_qcow2_header(&bad_bits).is_none());

    let mut bad_rco = sample_v3_header();
    bad_rco.refcount_order = 7;
    assert!(encode_qcow2_header(&bad_rco).is_none());

    let mut unaligned = sample_v3_header();
    unaligned.header_length = 108;
    assert!(encode_qcow2_header(&unaligned).is_none());

    let mut wire = encode_qcow2_header(&sample_v3_header()).unwrap();
    wire.truncate(96);
    assert!(parse_qcow2_header(&wire).is_none());
}

#[test]
fn l2_entry_decodes_unallocated_zero_standard_and_compressed() {
    assert_eq!(
        decode_l2_entry(0, 16),
        Qcow2ClusterMapping::Unallocated
    );
    assert_eq!(
        decode_l2_entry(L2_STD_ZERO_FLAG, 16),
        Qcow2ClusterMapping::ZeroCluster
    );
    let std_entry = OFLAG_COPIED | 0x0010_0000;
    assert_eq!(
        decode_l2_entry(std_entry, 16),
        Qcow2ClusterMapping::StandardHostOffset {
            host_byte_offset: 0x0010_0000,
            refcount_one: true,
        }
    );
    let comp_entry = encode_compressed_l2_entry(0x0020_0200, 17, 16)
        .expect("compressed descriptor should encode");
    assert_eq!(
        decode_l2_entry(comp_entry, 16),
        Qcow2ClusterMapping::Compressed {
            host_byte_offset: 0x0020_0200,
            compressed_sectors: 17,
        }
    );
}

#[test]
fn resolve_guest_offset_via_l1_l2_walks_tables() {
    let hdr = sample_v3_header();
    let l1 = [OFLAG_COPIED | 0x0004_0000u64, 0u64];

    let mapping = resolve_guest_offset_via_l1_l2(&hdr, &l1, 65_536 * 3 + 0x123, |l2_off, idx| {
        assert_eq!(l2_off, 0x0004_0000);
        assert_eq!(idx, 3);
        Some(OFLAG_COPIED | 0x0050_0000)
    })
    .expect("guest offset should resolve");

    assert_eq!(
        standard_host_byte_offset(mapping, 65_536 * 3 + 0x123, hdr.cluster_bits),
        Some(0x0050_0123)
    );

    // Out-of-bounds virtual offset returns None.
    assert_eq!(
        resolve_guest_offset_via_l1_l2(&hdr, &l1, hdr.size + 512, |_, _| None),
        None
    );
}
