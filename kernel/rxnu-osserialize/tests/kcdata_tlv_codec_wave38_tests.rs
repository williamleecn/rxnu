#![forbid(unsafe_code)]

//! Wave 38 Track 6 (Phase 264): `kcdata.h` binary TLV codec & schema inspector tests.

use rxnu_osserialize::kcdata_tlv_codec::*;

#[test]
fn roundtrip_crashinfo_descriptors_and_containers() {
    let mut b = KcdataBufferBuilder::new(KCDATA_BUFFER_BEGIN_CRASHINFO, 0).unwrap();
    b.push_uint32_desc("exit_reason", 42);
    b.push_uint64_desc("fault_addr", 0xDEAD_BEEF_CAFE_0001);
    b.push_int32_desc("signal", -9);
    b.push_string_desc("proc_name", "com.apple.rxnu.test");
    b.begin_container(0x801, 1001).unwrap();
    b.push_bindata_desc("sig_bytes", &[1, 2, 3, 4, 5]);
    b.end_container(1001).unwrap();
    let wire = b.finish().unwrap();

    let parsed = KcdataBufferParser::parse(&wire).unwrap();
    assert_eq!(parsed.begin_magic, KCDATA_BUFFER_BEGIN_CRASHINFO);
    assert_eq!(parsed.records.len(), 7);
    assert_eq!(
        parsed.records[0],
        KcdataRecord::Uint32Desc {
            desc: "exit_reason".into(),
            value: 42
        }
    );
    assert_eq!(
        parsed.records[3],
        KcdataRecord::StringDesc {
            desc: "proc_name".into(),
            value: "com.apple.rxnu.test".into()
        }
    );
    let summary = summarize_record_counts(&parsed);
    assert!(!summary.is_empty());
}

#[test]
fn array_pad_decodes_exact_unpadded_length() {
    let mut b = KcdataBufferBuilder::new(KCDATA_BUFFER_BEGIN_STACKSHOT, 7).unwrap();
    // 5 bytes -> aligned to 16 bytes -> padding = 11 (KCDATA_TYPE_ARRAY_PADb = 0x2b)
    b.push_array_padded(0x900, 5, &[10, 20, 30, 40, 50]);
    let wire = b.finish().unwrap();

    let parsed = KcdataBufferParser::parse(&wire).unwrap();
    assert_eq!(parsed.begin_magic, KCDATA_BUFFER_BEGIN_STACKSHOT);
    assert_eq!(parsed.begin_flags, 7);
    match &parsed.records[0] {
        KcdataRecord::Array {
            elem_type,
            elem_count,
            padding,
            data,
        } => {
            assert_eq!(*elem_type, 0x900);
            assert_eq!(*elem_count, 5);
            assert_eq!(*padding, 11);
            assert_eq!(data.as_slice(), &[10, 20, 30, 40, 50]);
        }
        other => panic!("expected Array, got {:?}", other),
    }
}

#[test]
fn typedefinition_subtype_descriptor_roundtrip() {
    let def = KcdataTypeDefinition {
        type_id: 0x805,
        name: "io_stats".into(),
        elements: vec![
            KcdataSubtypeDescriptor {
                kcs_flags: KCS_SUBTYPE_FLAGS_NONE,
                kcs_elem_type: KC_ST_UINT64,
                kcs_elem_offset: 0,
                kcs_elem_size: 8,
                kcs_name: "reads".into(),
            },
            KcdataSubtypeDescriptor {
                kcs_flags: KCS_SUBTYPE_FLAGS_ARRAY,
                kcs_elem_type: KC_ST_UINT8,
                kcs_elem_offset: 8,
                kcs_elem_size: (4u32 << 16) | 1u32,
                kcs_name: "tag".into(),
            },
        ],
    };
    let mut b = KcdataBufferBuilder::new(KCDATA_BUFFER_BEGIN_OS_REASON, 0).unwrap();
    b.push_type_definition(&def);
    let wire = b.finish().unwrap();

    let parsed = KcdataBufferParser::parse(&wire).unwrap();
    match &parsed.records[0] {
        KcdataRecord::TypeDefinition(decoded) => {
            assert_eq!(decoded, &def);
            assert_eq!(decoded.elements[1].elem_count(), 4);
            assert_eq!(decoded.elements[1].total_elem_size(), 4);
        }
        other => panic!("expected TypeDefinition, got {:?}", other),
    }
}

#[test]
fn rejects_unmatched_and_unclosed_containers() {
    let mut b = KcdataBufferBuilder::new(KCDATA_BUFFER_BEGIN_DELTA_STACKSHOT, 0).unwrap();
    b.begin_container(1, 55).unwrap();
    assert_eq!(b.end_container(99), Err(KcdataError::UnmatchedContainerEnd));
    assert_eq!(b.finish(), Err(KcdataError::UnclosedContainers(1)));
}

#[test]
fn rejects_invalid_magic_missing_end_and_truncated_item() {
    assert_eq!(
        KcdataBufferBuilder::new(0x1234_5678, 0).unwrap_err(),
        KcdataError::InvalidBeginMagic(0x1234_5678)
    );
    let mut b = KcdataBufferBuilder::new(KCDATA_BUFFER_BEGIN_XNUPOST_CONFIG, 0).unwrap();
    b.push_uint32_desc("k", 1);
    let full = b.finish().unwrap();
    assert_eq!(
        KcdataBufferParser::parse(&full[..full.len() - 16]),
        Err(KcdataError::MissingBufferEnd)
    );
    assert_eq!(
        KcdataBufferParser::parse(&full[..KCDATA_ITEM_HEADER_SIZE * 2 + 4]),
        Err(KcdataError::TruncatedItem)
    );
}
