#![forbid(unsafe_code)]

use rxnu_rkext_loader::dyld_kernel_fixups_ndr_darwin25::{
    apply_page_in_chain_fixups, apply_segment_page_in_fixups, ChainedPtr64KernelCacheRebase,
    DyldKernelFixupError, DyldKernelImageInfo, DyldKernelImageList, DyldKernelProcessInfo,
    FsId, FsObjId, NdrRecordWire, ThreadedRebaseEntry, DYLD_CHAINED_PTR_64_KERNEL_CACHE,
    DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_NONE,
    DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, KC_NUM_KINDS, NDR_CHAR_ASCII, NDR_FLOAT_IEEE,
    NDR_INT_BIG_ENDIAN, NDR_INT_LITTLE_ENDIAN, NDR_RECORD_X86_64_NATIVE,
};

#[test]
fn dyld_kernel_image_and_process_info_roundtrip() {
    let img = DyldKernelImageInfo {
        uuid: [0x11; 16],
        fsobjid: FsObjId {
            fid_objno: 42,
            fid_generation: 7,
        },
        fsid: FsId { val: [1, -2] },
        load_addr: 0xFFFF_FF80_0020_0000,
    };
    let wire = img.encode_le();
    assert_eq!(DyldKernelImageInfo::decode_le(&wire).unwrap(), img);

    let mut list = DyldKernelImageList::new(img, 3);
    let kext_img = DyldKernelImageInfo {
        uuid: [0x22; 16],
        fsobjid: FsObjId {
            fid_objno: 99,
            fid_generation: 1,
        },
        fsid: FsId { val: [3, 4] },
        load_addr: 0xFFFF_FF80_0100_0000,
    };
    list.push(kext_img, 123_456, true);
    assert_eq!(list.len(), 1);
    assert_eq!(list.find_by_uuid(&[0x22; 16]), Some(&kext_img));
    assert_eq!(list.find_by_load_addr(0xFFFF_FF80_0100_0000), Some(&kext_img));

    let pinfo_wire = list.process_info().encode_le();
    let pinfo = DyldKernelProcessInfo::decode_le(&pinfo_wire).unwrap();
    assert_eq!(pinfo.image_count, 1);
    assert_eq!(pinfo.initial_image_count, 1);
    assert_eq!(pinfo.timestamp, 123_456);
    assert_eq!(pinfo.dyld_state, 3);
    assert!(!pinfo.no_cache);
}

#[test]
fn chained_ptr_64_kernel_cache_bitfield_pack_unpack() {
    let entry = ChainedPtr64KernelCacheRebase {
        target: 0x1234_5678,
        cache_level: 2,
        diversity: 0xABCD,
        addr_div: true,
        key: 3,
        next: 16,
        is_auth: true,
    };
    let raw = entry.pack();
    let decoded = ChainedPtr64KernelCacheRebase::unpack(raw);
    assert_eq!(decoded, entry);
    assert_eq!(decoded.key_name(), "DB");
}

#[test]
fn apply_page_in_chain_fixups_x86_64_and_arm64_stride() {
    let mut base_ptrs = [0u64; KC_NUM_KINDS];
    base_ptrs[0] = 0xFFFF_FF80_0000_0000;
    base_ptrs[1] = 0xFFFF_FF80_2000_0000;

    // DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE uses 1-byte stride
    let mut page = [0u8; 4096];
    let p0 = ChainedPtr64KernelCacheRebase {
        target: 0x1000,
        cache_level: 0,
        diversity: 0,
        addr_div: false,
        key: 0,
        next: 16, // +16 bytes
        is_auth: false,
    };
    let p1 = ChainedPtr64KernelCacheRebase {
        target: 0x2000,
        cache_level: 1,
        diversity: 0,
        addr_div: false,
        key: 0,
        next: 0, // end
        is_auth: false,
    };
    page[8..16].copy_from_slice(&p0.pack().to_le_bytes());
    page[24..32].copy_from_slice(&p1.pack().to_le_bytes());

    let n = apply_page_in_chain_fixups(
        &mut page,
        8,
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
        &base_ptrs,
        false,
    )
    .unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        u64::from_le_bytes(page[8..16].try_into().unwrap()),
        0xFFFF_FF80_0000_1000
    );
    assert_eq!(
        u64::from_le_bytes(page[24..32].try_into().unwrap()),
        0xFFFF_FF80_2000_2000
    );

    // DYLD_CHAINED_PTR_64_KERNEL_CACHE uses 4-byte stride
    let mut seg = [0u8; 8192];
    let q0 = ChainedPtr64KernelCacheRebase {
        target: 0x400,
        cache_level: 0,
        diversity: 0,
        addr_div: false,
        key: 0,
        next: 4, // +16 bytes (4 * 4)
        is_auth: false,
    };
    seg[4096..4104].copy_from_slice(&q0.pack().to_le_bytes());
    seg[4112..4120].copy_from_slice(&p1.pack().to_le_bytes());

    let starts = [DYLD_CHAINED_PTR_START_NONE, 0];
    let m = apply_segment_page_in_fixups(
        &mut seg,
        4096,
        DYLD_CHAINED_PTR_64_KERNEL_CACHE,
        &starts,
        &base_ptrs,
        false,
    )
    .unwrap();
    assert_eq!(m, 2);
    assert_eq!(
        u64::from_le_bytes(seg[4096..4104].try_into().unwrap()),
        0xFFFF_FF80_0000_0400
    );
    assert_eq!(
        u64::from_le_bytes(seg[4112..4120].try_into().unwrap()),
        0xFFFF_FF80_2000_2000
    );
}

#[test]
fn apply_page_in_chain_fixups_rejects_auth_multi_and_bad_level() {
    let mut base_ptrs = [0u64; KC_NUM_KINDS];
    base_ptrs[0] = 0xFFFF_FF80_0000_0000;
    let mut page = [0u8; 4096];

    // Auth fixup rejected when allow_auth == false
    let auth = ChainedPtr64KernelCacheRebase {
        target: 0x100,
        cache_level: 0,
        diversity: 0x1234,
        addr_div: true,
        key: 0,
        next: 0,
        is_auth: true,
    };
    page[0..8].copy_from_slice(&auth.pack().to_le_bytes());
    assert_eq!(
        apply_page_in_chain_fixups(&mut page, 0, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, &base_ptrs, false),
        Err(DyldKernelFixupError::UnexpectedAuthFixup)
    );

    // Multi-start rejected
    assert_eq!(
        apply_page_in_chain_fixups(
            &mut page,
            DYLD_CHAINED_PTR_START_MULTI,
            DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
            &base_ptrs,
            false
        ),
        Err(DyldKernelFixupError::MultiStartUnsupported)
    );

    // Unpopulated cache level rejected
    let bad_lvl = ChainedPtr64KernelCacheRebase {
        target: 0x100,
        cache_level: 3,
        diversity: 0,
        addr_div: false,
        key: 0,
        next: 0,
        is_auth: false,
    };
    page[0..8].copy_from_slice(&bad_lvl.pack().to_le_bytes());
    assert_eq!(
        apply_page_in_chain_fixups(&mut page, 0, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, &base_ptrs, false),
        Err(DyldKernelFixupError::InvalidCacheLevel(3))
    );
}

#[test]
fn threaded_rebase_and_ndr_endian_conversion() {
    let raw_unauth = 0x0000_0000_0000_1234u64 | (2u64 << 51);
    let tr = ThreadedRebaseEntry::unpack(raw_unauth);
    assert!(tr.is_rebase);
    assert!(!tr.is_authenticated);
    assert_eq!(tr.delta, 2);
    assert_eq!(tr.resolve_unauth_rebase(0x1000), 0x2234);

    let native = NDR_RECORD_X86_64_NATIVE;
    assert_eq!(native.int_rep, NDR_INT_LITTLE_ENDIAN);
    assert_eq!(native.char_rep, NDR_CHAR_ASCII);
    assert_eq!(native.float_rep, NDR_FLOAT_IEEE);
    assert!(!native.needs_swap_for_native_le());
    assert_eq!(native.normalize_u32(0x1234_5678), 0x1234_5678);

    let be = NdrRecordWire {
        int_rep: NDR_INT_BIG_ENDIAN,
        ..native
    };
    let wire = be.encode();
    let decoded = NdrRecordWire::decode(&wire).unwrap();
    assert!(decoded.is_big_endian());
    assert!(decoded.needs_swap_for_native_le());
    assert_eq!(decoded.normalize_u16(0x1234), 0x3412);
    assert_eq!(decoded.normalize_u32(0x1234_5678), 0x7856_3412);
    assert_eq!(decoded.normalize_u64(0x0102_0304_0506_0708), 0x0807_0605_0403_0201);
}
