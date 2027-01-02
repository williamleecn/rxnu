#![forbid(unsafe_code)]

use std::cmp::Ordering;

use rxnu_apfs::xattr_sibling_spec::{
    ApfsSiblingLinkKeyWire, ApfsSiblingLinkValWire, ApfsSiblingMapKeyWire, ApfsSiblingMapValWire,
    ApfsXattrDstreamWire, ApfsXattrKeyWire, ApfsXattrValWire, XattrSiblingSpecError,
    APFS_TYPE_SIBLING_LINK, APFS_TYPE_SIBLING_MAP, APFS_TYPE_XATTR, SIBLING_LINK_KEY_WIRE_SIZE,
    SIBLING_MAP_KEY_WIRE_SIZE, SIBLING_MAP_VAL_WIRE_SIZE, XATTR_DATA_EMBEDDED, XATTR_DATA_STREAM,
    XATTR_DSTREAM_WIRE_SIZE, XATTR_FILE_SYSTEM_OWNED, XATTR_MAX_EMBEDDED_SIZE, XATTR_RESERVED_8,
};
use rxnu_apfs::xf_blob_ext_spec::ApfsDstreamWire;

#[test]
fn test_xattr_and_sibling_constants() {
    assert_eq!(APFS_TYPE_XATTR, 4);
    assert_eq!(APFS_TYPE_SIBLING_LINK, 5);
    assert_eq!(APFS_TYPE_SIBLING_MAP, 12);
    assert_eq!(XATTR_DATA_STREAM, 0x0001);
    assert_eq!(XATTR_DATA_EMBEDDED, 0x0002);
    assert_eq!(XATTR_FILE_SYSTEM_OWNED, 0x0004);
    assert_eq!(XATTR_RESERVED_8, 0x0008);
    assert_eq!(XATTR_MAX_EMBEDDED_SIZE, 3804);
    assert_eq!(XATTR_DSTREAM_WIRE_SIZE, 48);
}

#[test]
fn test_xattr_key_wire_roundtrip_and_ordering() {
    let k1 = ApfsXattrKeyWire {
        obj_id: 100,
        name: String::from("com.apple.decmpfs"),
    };
    let k2 = ApfsXattrKeyWire {
        obj_id: 100,
        name: String::from("com.apple.fs.symlink"),
    };
    let w1 = k1.encode_le().expect("encode xattr key");
    assert_eq!(w1.last(), Some(&0u8));
    assert_eq!(ApfsXattrKeyWire::decode_le(&w1), Ok(k1.clone()));
    assert_eq!(k1.cmp_key(&k2), Ordering::Less);

    let mut bad = w1;
    bad[7] = (APFS_TYPE_SIBLING_LINK << 4) as u8;
    assert_eq!(
        ApfsXattrKeyWire::decode_le(&bad),
        Err(XattrSiblingSpecError::InvalidKeyType)
    );
}

#[test]
fn test_xattr_val_embedded_and_validation_errors() {
    let ok_val = ApfsXattrValWire {
        flags: XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED,
        xdata: b"inline-payload".to_vec(),
    };
    let enc = ok_val.encode_le().expect("encode embedded xattr");
    assert_eq!(ApfsXattrValWire::decode_le(&enc), Ok(ok_val));

    // Mutually exclusive flags must fail.
    let bad_flags = ApfsXattrValWire {
        flags: XATTR_DATA_STREAM | XATTR_DATA_EMBEDDED,
        xdata: vec![0u8; XATTR_DSTREAM_WIRE_SIZE],
    };
    assert_eq!(
        bad_flags.encode_le(),
        Err(XattrSiblingSpecError::InvalidFlags)
    );

    // Embedded > 3804 must fail.
    let too_big = ApfsXattrValWire {
        flags: XATTR_DATA_EMBEDDED,
        xdata: vec![0u8; XATTR_MAX_EMBEDDED_SIZE + 1],
    };
    assert_eq!(
        too_big.encode_le(),
        Err(XattrSiblingSpecError::EmbeddedTooLarge)
    );
}

#[test]
fn test_xattr_dstream_wire_48b_roundtrip() {
    let ds = ApfsXattrDstreamWire {
        xattr_obj_id: 9001,
        dstream: ApfsDstreamWire {
            size: 65_536,
            alloced_size: 69_632,
            default_crypto_id: 4,
            total_bytes_written: 65_536,
            total_bytes_read: 4_096,
        },
    };
    let wire = ds.encode_le();
    assert_eq!(wire.len(), 48);
    assert_eq!(ApfsXattrDstreamWire::decode_le(&wire), Ok(ds));

    let val = ApfsXattrValWire {
        flags: XATTR_DATA_STREAM,
        xdata: wire.to_vec(),
    };
    let enc = val.encode_le().expect("encode dstream xattr val");
    assert_eq!(ApfsXattrValWire::decode_le(&enc), Ok(val));

    let bad_len = ApfsXattrValWire {
        flags: XATTR_DATA_STREAM,
        xdata: wire[..40].to_vec(),
    };
    assert_eq!(bad_len.encode_le(), Err(XattrSiblingSpecError::Truncated));
}

#[test]
fn test_sibling_link_and_map_wire_roundtrip_and_cmp() {
    let sk1 = ApfsSiblingLinkKeyWire {
        obj_id: 50,
        sibling_id: 10,
    };
    let sk2 = ApfsSiblingLinkKeyWire {
        obj_id: 50,
        sibling_id: 20,
    };
    let skw = sk1.encode_le();
    assert_eq!(skw.len(), SIBLING_LINK_KEY_WIRE_SIZE);
    assert_eq!(ApfsSiblingLinkKeyWire::decode_le(&skw), Ok(sk1));
    assert_eq!(sk1.cmp_key(&sk2), Ordering::Less);

    let sv = ApfsSiblingLinkValWire {
        parent_id: 2,
        name: String::from("hardlink_alias"),
    };
    let svw = sv.encode_le().expect("encode sibling val");
    assert_eq!(svw.last(), Some(&0u8));
    assert_eq!(ApfsSiblingLinkValWire::decode_le(&svw), Ok(sv));

    let mk = ApfsSiblingMapKeyWire { sibling_id: 10 };
    let mkw = mk.encode_le();
    assert_eq!(mkw.len(), SIBLING_MAP_KEY_WIRE_SIZE);
    assert_eq!(ApfsSiblingMapKeyWire::decode_le(&mkw), Ok(mk));

    let mv = ApfsSiblingMapValWire { file_id: 50 };
    let mvw = mv.encode_le();
    assert_eq!(mvw.len(), SIBLING_MAP_VAL_WIRE_SIZE);
    assert_eq!(ApfsSiblingMapValWire::decode_le(&mvw), Ok(mv));
}
