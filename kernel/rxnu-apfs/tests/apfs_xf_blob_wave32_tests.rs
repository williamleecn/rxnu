#![forbid(unsafe_code)]

use rxnu_apfs::xf_blob_ext_spec::{
    align_up_8, find_document_id, find_dstream, find_finder_info, find_name, find_rdev,
    find_sparse_bytes, parse_xf_blob, ApfsDstreamWire, ApfsXfBlobBuilder, XfBlobError,
    APFS_DSTREAM_WIRE_SIZE, APFS_FINDER_INFO_SIZE, DREC_EXT_TYPE_SIBLING_ID,
    INO_EXT_TYPE_ATTRIBUTION_TAG, INO_EXT_TYPE_DIR_STATS_KEY, INO_EXT_TYPE_DOCUMENT_ID,
    INO_EXT_TYPE_DSTREAM, INO_EXT_TYPE_FINDER_INFO, INO_EXT_TYPE_FS_UUID, INO_EXT_TYPE_NAME,
    INO_EXT_TYPE_ORIG_SYNC_ROOT_ID, INO_EXT_TYPE_PREV_FSIZE, INO_EXT_TYPE_PURGEABLE_FLAGS,
    INO_EXT_TYPE_RDEV, INO_EXT_TYPE_SNAP_XID, INO_EXT_TYPE_SPARSE_BYTES, XF_DATA_DEPENDENT,
    XF_DO_NOT_COPY, XF_SYSTEM_FIELD, XF_USER_FIELD,
};

#[test]
fn test_xf_blob_constants_and_alignment() {
    assert_eq!(INO_EXT_TYPE_SNAP_XID, 1);
    assert_eq!(INO_EXT_TYPE_DOCUMENT_ID, 3);
    assert_eq!(INO_EXT_TYPE_NAME, 4);
    assert_eq!(INO_EXT_TYPE_PREV_FSIZE, 5);
    assert_eq!(INO_EXT_TYPE_FINDER_INFO, 7);
    assert_eq!(INO_EXT_TYPE_DSTREAM, 8);
    assert_eq!(INO_EXT_TYPE_DIR_STATS_KEY, 10);
    assert_eq!(INO_EXT_TYPE_FS_UUID, 11);
    assert_eq!(INO_EXT_TYPE_SPARSE_BYTES, 13);
    assert_eq!(INO_EXT_TYPE_RDEV, 14);
    assert_eq!(INO_EXT_TYPE_PURGEABLE_FLAGS, 15);
    assert_eq!(INO_EXT_TYPE_ORIG_SYNC_ROOT_ID, 16);
    assert_eq!(INO_EXT_TYPE_ATTRIBUTION_TAG, 17);
    assert_eq!(DREC_EXT_TYPE_SIBLING_ID, 1);
    assert_eq!(XF_DATA_DEPENDENT, 0x01);
    assert_eq!(XF_DO_NOT_COPY, 0x02);
    assert_eq!(XF_USER_FIELD, 0x10);
    assert_eq!(XF_SYSTEM_FIELD, 0x20);
    assert_eq!(align_up_8(0), 0);
    assert_eq!(align_up_8(1), 8);
    assert_eq!(align_up_8(8), 8);
    assert_eq!(align_up_8(9), 16);
}

#[test]
fn test_dstream_wire_roundtrip_and_truncation() {
    let ds = ApfsDstreamWire {
        size: 100_000,
        alloced_size: 102_400,
        default_crypto_id: 7,
        total_bytes_written: 150_000,
        total_bytes_read: 42_000,
    };
    let wire = ds.encode_le();
    assert_eq!(wire.len(), APFS_DSTREAM_WIRE_SIZE);
    assert_eq!(wire.len(), 40);
    assert_eq!(ApfsDstreamWire::decode_le(&wire), Ok(ds));
    assert_eq!(
        ApfsDstreamWire::decode_le(&wire[..APFS_DSTREAM_WIRE_SIZE - 1]),
        Err(XfBlobError::Truncated)
    );
}

#[test]
fn test_xf_blob_builder_and_typed_lookups() {
    let ds = ApfsDstreamWire {
        size: 8192,
        alloced_size: 12288,
        default_crypto_id: 4,
        total_bytes_written: 8192,
        total_bytes_read: 4096,
    };
    let mut finder = [0u8; APFS_FINDER_INFO_SIZE];
    finder[0..4].copy_from_slice(b"TEXT");
    finder[4..8].copy_from_slice(b"ttxt");

    let mut builder = ApfsXfBlobBuilder::new();
    builder
        .push_name("hello.txt")
        .push_dstream(&ds)
        .push_document_id(99)
        .push_sparse_bytes(4096)
        .push_finder_info(&finder)
        .push_rdev(0x0102_0304);

    let blob = builder.build().expect("build xf_blob");
    let fields = parse_xf_blob(&blob).expect("parse xf_blob");
    assert_eq!(fields.len(), 6);
    assert_eq!(find_name(&fields), Some("hello.txt"));
    assert_eq!(find_dstream(&fields), Some(ds));
    assert_eq!(find_document_id(&fields), Some(99));
    assert_eq!(find_sparse_bytes(&fields), Some(4096));
    assert_eq!(find_finder_info(&fields), Some(&finder));
    assert_eq!(find_rdev(&fields), Some(0x0102_0304));
}

#[test]
fn test_xf_blob_8byte_padding_and_zero_copy() {
    let mut builder = ApfsXfBlobBuilder::new();
    builder
        .push_raw(INO_EXT_TYPE_ATTRIBUTION_TAG, XF_SYSTEM_FIELD, &[1, 2, 3])
        .push_name("a"); // payload "a\0" (2 bytes)

    let blob = builder.build().expect("build padded blob");
    // header(4) + 2*x_field(8) + align8(3)=8 + align8(2)=8 = 28 bytes
    assert_eq!(blob.len(), 28);
    let fields = parse_xf_blob(&blob).expect("parse padded blob");
    assert_eq!(fields[0].data, &[1, 2, 3]);
    assert_eq!(find_name(&fields), Some("a"));
    // Verify zero-copy pointer lies directly inside `blob`.
    let blob_start = blob.as_ptr() as usize;
    let blob_end = blob_start + blob.len();
    let field_ptr = fields[0].data.as_ptr() as usize;
    assert!(field_ptr >= blob_start && field_ptr + 3 <= blob_end);
}

#[test]
fn test_xf_blob_empty_and_truncation_errors() {
    let empty = ApfsXfBlobBuilder::new().build().expect("empty build");
    assert_eq!(empty.len(), 4);
    assert_eq!(parse_xf_blob(&empty).expect("empty parse").len(), 0);
    assert_eq!(parse_xf_blob(&[0, 1]), Err(XfBlobError::Truncated));

    let mut builder = ApfsXfBlobBuilder::new();
    builder.push_document_id(123);
    let blob = builder.build().expect("build");
    assert_eq!(parse_xf_blob(&blob[..blob.len() - 1]), Err(XfBlobError::Truncated));
}
