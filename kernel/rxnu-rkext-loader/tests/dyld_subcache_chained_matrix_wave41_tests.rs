#![forbid(unsafe_code)]

//! Wave 41 Track 6 (Phase 294): `dyld` multi-subcache & `DYLD_CHAINED_PTR_*` matrix tests.

use rxnu_rkext_loader::dyld_subcache_chained_matrix_spec::*;
use rxnu_rkext_loader::macho_fat_fixups::{
    DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_64_OFFSET,
    DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
};

#[test]
fn subcache_v1_and_v2_entry_roundtrip() {
    let v1 = DyldSubcacheEntryV1 { uuid: [0x22; 16], cache_vm_offset: 0x1000_0000 };
    assert_eq!(DyldSubcacheEntryV1::parse(&v1.encode()).unwrap(), v1);
    assert_eq!(DyldSubcacheEntryV1::default_suffix(2), ".2");

    let v2 = DyldSubcacheEntryV2::new([0x33; 16], 0x2000_0000, ".symbols");
    let dec = DyldSubcacheEntryV2::parse(&v2.encode()).unwrap();
    assert_eq!(dec, v2);
    assert_eq!(dec.suffix_str().unwrap(), ".symbols");
}

#[test]
fn subcache_catalog_routes_vm_addr_and_verifies_symbols_uuid() {
    let mut cat = DyldSubcacheCatalog::new(0x7FFF_0000_0000, Some([0xAA; 16]));
    cat.add_span(SubcacheSpan {
        index: 0,
        suffix: ".01".into(),
        uuid: [0x01; 16],
        vm_offset: 0,
        vm_size: 0x1000_0000,
    });
    cat.add_span(SubcacheSpan {
        index: 1,
        suffix: ".02".into(),
        uuid: [0x02; 16],
        vm_offset: 0x1000_0000,
        vm_size: 0x0800_0000,
    });
    assert!(cat.verify_symbols_uuid(&[0xAA; 16]).is_ok());
    assert_eq!(
        cat.verify_symbols_uuid(&[0xBB; 16]),
        Err(SubcacheMatrixError::SymbolCacheUuidMismatch)
    );
    assert_eq!(cat.route_vm_addr(0x7FFF_1200_0040), Ok((1, 0x0200_0040)));
    assert_eq!(
        cat.route_vm_addr(0x7FFF_3000_0000),
        Err(SubcacheMatrixError::SubcacheNotFound(0x7FFF_3000_0000))
    );
}

#[test]
fn chained_ptr_64_offset_rebase_and_bind_decode() {
    let rebase = (2u64 << 51) | 0x4000;
    let dec = decode_chained_matrix_slot(DYLD_CHAINED_PTR_64_OFFSET, rebase).unwrap();
    assert_eq!(dec, ChainedMatrixFixup::Rebase64 { target: 0x4000, high8: 0, next: 2 });

    let bind = (1u64 << 63) | (1u64 << 51) | (5u64 << 24) | 42;
    let dec_b = decode_chained_matrix_slot(DYLD_CHAINED_PTR_64, bind).unwrap();
    assert_eq!(dec_b, ChainedMatrixFixup::Bind64 { ordinal: 42, addend: 5, next: 1 });
}

#[test]
fn kernel_cache_64_and_x86_64_stride_1_rebase_apply() {
    // DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE uses 1-byte stride.
    assert_eq!(matrix_stride_bytes(DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE), Some(1));
    let mut buf = vec![0u8; 32];
    let s0 = (16u64 << 51) | (1u64 << 30) | 0x1000;
    let s1 = (0u64 << 51) | (2u64 << 30) | 0x2000;
    buf[0..8].copy_from_slice(&s0.to_le_bytes());
    buf[16..24].copy_from_slice(&s1.to_le_bytes());
    let n = apply_chained_matrix_rebases(
        &mut buf,
        0,
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
        0xFFFF_FF80_0000_0000,
        0x0040_0000,
    )
    .unwrap();
    assert_eq!(n, 2);
    assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap()), 0xFFFF_FF80_0040_1000);
    assert_eq!(u64::from_le_bytes(buf[16..24].try_into().unwrap()), 0xFFFF_FF80_0040_2000);

    let kc_raw = (1u64 << 63) | (2u64 << 30) | 0x3333;
    let dec = decode_chained_matrix_slot(DYLD_CHAINED_PTR_64_KERNEL_CACHE, kc_raw).unwrap();
    match dec {
        ChainedMatrixFixup::KernelCacheRebase { target, cache_level, auth, .. } => {
            assert_eq!(target, 0x3333);
            assert_eq!(cache_level, 2);
            assert!(auth);
        }
        other => panic!("unexpected: {:?}", other),
    }
}

#[test]
fn rejects_unsupported_pointer_format() {
    assert_eq!(
        decode_chained_matrix_slot(99, 0),
        Err(SubcacheMatrixError::UnsupportedPointerFormat(99))
    );
}
