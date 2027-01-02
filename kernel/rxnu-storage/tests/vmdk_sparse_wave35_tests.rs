#![forbid(unsafe_code)]

use rxnu_storage::vmdk_sparse_spec::{
    encode_vmdk_sparse_header_512, parse_vmdk_descriptor_text, parse_vmdk_sparse_header,
    resolve_vmdk_sector, VmdkSectorMapping, VmdkSparseHeaderWire, VMDK_COMPRESS_DEFLATE,
    VMDK_DEFAULT_NUM_GTES_PER_GT, VMDK_DOUBLE_END_LINE_CHAR1, VMDK_DOUBLE_END_LINE_CHAR2,
    VMDK_FLAG_COMPRESSED_GRAINS, VMDK_FLAG_HAS_MARKERS, VMDK_FLAG_VALID_NEWLINE_TEST,
    VMDK_GD_AT_END, VMDK_GTE_UNALLOCATED, VMDK_GTE_ZERO, VMDK_NON_END_LINE_CHAR,
    VMDK_SINGLE_END_LINE_CHAR, VMDK_SPARSE_MAGIC,
};

fn sample_vmdk_hdr(version: u32) -> VmdkSparseHeaderWire {
    VmdkSparseHeaderWire {
        magic: VMDK_SPARSE_MAGIC,
        version,
        flags: VMDK_FLAG_VALID_NEWLINE_TEST
            | VMDK_FLAG_COMPRESSED_GRAINS
            | VMDK_FLAG_HAS_MARKERS,
        capacity_sectors: 4_194_304,
        grain_size_sectors: 128,
        descriptor_offset: 1,
        descriptor_size: 20,
        num_gtes_per_gt: VMDK_DEFAULT_NUM_GTES_PER_GT,
        rgd_offset: 0,
        gd_offset: VMDK_GD_AT_END,
        over_head: 128,
        unclean_shutdown: false,
        single_end_line_char: VMDK_SINGLE_END_LINE_CHAR,
        non_end_line_char: VMDK_NON_END_LINE_CHAR,
        double_end_line_char1: VMDK_DOUBLE_END_LINE_CHAR1,
        double_end_line_char2: VMDK_DOUBLE_END_LINE_CHAR2,
        compress_algorithm: VMDK_COMPRESS_DEFLATE,
    }
}

#[test]
fn vmdk_sparse_header_roundtrip_and_flags() {
    let hdr = sample_vmdk_hdr(3);
    let wire = encode_vmdk_sparse_header_512(&hdr).expect("valid VMDK header");
    assert_eq!(&wire[0..4], b"KDMV");
    let parsed = parse_vmdk_sparse_header(&wire).expect("valid VMDK header parses");
    assert_eq!(parsed, hdr);
    assert!(parsed.has_gd_at_end());
    assert!(parsed.has_compressed_grains());
}

#[test]
fn vmdk_header_rejects_bad_magic_version_and_newline_markers() {
    let mut bad_magic = sample_vmdk_hdr(1);
    bad_magic.magic = 0xDEAD_BEEF;
    assert!(encode_vmdk_sparse_header_512(&bad_magic).is_none());

    let mut bad_ver = sample_vmdk_hdr(4);
    assert!(encode_vmdk_sparse_header_512(&bad_ver).is_none());
    bad_ver.version = 0;
    assert!(encode_vmdk_sparse_header_512(&bad_ver).is_none());

    let mut bad_nl = sample_vmdk_hdr(2);
    bad_nl.single_end_line_char = b'\r';
    assert!(encode_vmdk_sparse_header_512(&bad_nl).is_none());
}

#[test]
fn vmdk_gd_gt_grain_resolution_v3() {
    let hdr = sample_vmdk_hdr(3);
    let gd = [256u32, 0u32];

    // Grain 0 -> unallocated zero.
    assert_eq!(
        resolve_vmdk_sector(&hdr, &gd, 10, |gt_sec, idx| {
            assert_eq!(gt_sec, 256);
            assert_eq!(idx, 0);
            Some(VMDK_GTE_UNALLOCATED)
        }),
        Some(VmdkSectorMapping::UnallocatedZero)
    );
    // Grain 1 -> streamOptimized zero-grain GTE (1) in v3.
    assert_eq!(
        resolve_vmdk_sector(&hdr, &gd, 128 + 5, |_, idx| {
            assert_eq!(idx, 1);
            Some(VMDK_GTE_ZERO)
        }),
        Some(VmdkSectorMapping::StreamOptimizedZero)
    );
    // Grain 2 -> allocated at sector 1024 + offset 7.
    assert_eq!(
        resolve_vmdk_sector(&hdr, &gd, 256 + 7, |_, idx| {
            assert_eq!(idx, 2);
            Some(1024)
        }),
        Some(VmdkSectorMapping::HostSector { lba: 1031 })
    );
}

#[test]
fn vmdk_unallocated_gd_entry_and_oob_guest_lba() {
    let hdr = sample_vmdk_hdr(1);
    let gd = [0u32];
    assert_eq!(
        resolve_vmdk_sector(&hdr, &gd, 50, |_, _| panic!("should not read GT")),
        Some(VmdkSectorMapping::UnallocatedZero)
    );
    assert_eq!(
        resolve_vmdk_sector(&hdr, &gd, hdr.capacity_sectors + 1, |_, _| None),
        None
    );
}

#[test]
fn vmdk_text_descriptor_parses_metadata_and_extents() {
    let text = r#"
# Disk DescriptorFile
version=1
CID=1234abcd
parentCID=ffffffff
createType="monolithicSparse"

# Extent description
RW 4194304 SPARSE "macos-root.vmdk"
RDONLY 2048 FLAT "bios-boot.raw"
"#;
    let d = parse_vmdk_descriptor_text(text);
    assert_eq!(d.version, Some(1));
    assert_eq!(d.cid, Some(0x1234_ABCD));
    assert_eq!(d.parent_cid, Some(0xFFFF_FFFF));
    assert_eq!(d.create_type.as_deref(), Some("monolithicSparse"));
    assert_eq!(d.extents.len(), 2);
    assert_eq!(d.extents[0].access, "RW");
    assert_eq!(d.extents[0].sectors, 4_194_304);
    assert_eq!(d.extents[0].extent_type, "SPARSE");
    assert_eq!(d.extents[0].filename, "macos-root.vmdk");
    assert_eq!(d.extents[1].access, "RDONLY");
    assert_eq!(d.extents[1].extent_type, "FLAT");
    assert_eq!(d.extents[1].filename, "bios-boot.raw");
}
