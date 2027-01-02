#![forbid(unsafe_code)]

//! Wave 40 Track 6 (Phase 284): Apple `dyld` shared cache header/mapping/image/slide tests.

use rxnu_rkext_loader::dyld_shared_cache_slide_spec::*;

fn make_cache_header(magic: &[u8; 16], max_slide: u64, cache_type: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 0x300];
    buf[0..16].copy_from_slice(magic);
    buf[0x10..0x14].copy_from_slice(&0x200u32.to_le_bytes()); // mappingOffset
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // mappingCount
    buf[0x58..0x68].copy_from_slice(&[0x11; 16]); // uuid
    buf[0x110..0x118].copy_from_slice(&max_slide.to_le_bytes());
    buf[0x118..0x120].copy_from_slice(&cache_type.to_le_bytes());
    buf[0x1C0..0x1C4].copy_from_slice(&0x240u32.to_le_bytes()); // imagesOffset
    buf[0x1C4..0x1C8].copy_from_slice(&1u32.to_le_bytes()); // imagesCount
    // Mapping 0: va=0x7FFF_8000_0000, size=0x1000, fileOffset=0x280
    buf[0x200..0x208].copy_from_slice(&0x7FFF_8000_0000u64.to_le_bytes());
    buf[0x208..0x210].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[0x210..0x218].copy_from_slice(&0x280u64.to_le_bytes());
    // Image 0: pathFileOffset = 0x280
    buf[0x240..0x248].copy_from_slice(&0x7FFF_8000_0100u64.to_le_bytes());
    buf[0x258..0x25C].copy_from_slice(&0x280u32.to_le_bytes());
    let path = b"/usr/lib/libSystem.B.dylib\0";
    buf[0x280..0x280 + path.len()].copy_from_slice(path);
    buf
}

#[test]
fn header_magics_slide_validation_and_uuid() {
    let raw = make_cache_header(DYLD_MAGIC_X86_64, 0x1000_0000, DYLD_CACHE_TYPE_PRODUCTION);
    let hdr = DyldCacheHeader::parse(&raw).unwrap();
    assert_eq!(hdr.arch, DyldCacheArch::X86_64);
    assert!(hdr.validate_slide(0x0010_0000).is_ok());
    assert_eq!(
        hdr.validate_slide(0x2000_0000),
        Err(DyldCacheError::SlideOutOfRange { slide: 0x2000_0000, max_slide: 0x1000_0000 })
    );
    assert_eq!(format_uuid_hex(&hdr.uuid), "11111111111111111111111111111111");

    let raw_arm = make_cache_header(DYLD_MAGIC_ARM64E, 0, DYLD_CACHE_TYPE_MULTI_CACHE);
    assert_eq!(DyldCacheHeader::parse(&raw_arm).unwrap().arch, DyldCacheArch::Arm64e);
}

#[test]
fn mapping_va_translation_and_image_path_resolution() {
    let raw = make_cache_header(DYLD_MAGIC_X86_64H, 0x1000_0000, DYLD_CACHE_TYPE_DEVELOPMENT);
    let hdr = DyldCacheHeader::parse(&raw).unwrap();
    let maps = read_mappings(&raw, &hdr).unwrap();
    assert_eq!(va_to_file_offset(&maps, 0x7FFF_8000_0100), Ok(0x380));
    assert_eq!(
        va_to_file_offset(&maps, 0x1234),
        Err(DyldCacheError::AddressNotMapped(0x1234))
    );
    let imgs = read_image_infos(&raw, &hdr).unwrap();
    assert_eq!(imgs[0].resolve_path(&raw).unwrap(), "/usr/lib/libSystem.B.dylib");
}

#[test]
fn rebase_page_v2_walks_delta_chain() {
    let delta_mask = 0x00FF_0000_0000_0000u64;
    let info = SlideInfoV2 { version: 2, page_size: 4096, delta_mask, value_add: 0x1000, };
    let mut page = vec![0u8; 64];
    // entry 0 at offset 0: delta=2 (next=8), raw_val=0x200
    let e0 = (2u64 << 48) | 0x200;
    // entry 1 at offset 8: delta=0 (end), raw_val=0x300
    let e1 = 0x300u64;
    page[0..8].copy_from_slice(&e0.to_le_bytes());
    page[8..16].copy_from_slice(&e1.to_le_bytes());

    let rebased = rebase_page_v2(&mut page, &info, 0, 0x4000).unwrap();
    assert_eq!(rebased, 2);
    assert_eq!(u64::from_le_bytes(page[0..8].try_into().unwrap()), 0x5200);
    assert_eq!(u64::from_le_bytes(page[8..16].try_into().unwrap()), 0x5300);
}

#[test]
fn rebase_page_v3_handles_plain_and_auth_pointers() {
    let info = SlideInfoV3 { version: 3, page_size: 4096, auth_value_add: 0x7FFF_0000_0000 };
    let mut page = vec![0u8; 64];
    // auth pointer at 0: bit 63 set, delta=1 (next=8), offset=0x1234
    let p0 = (1u64 << 63) | (1u64 << 51) | 0x1234;
    // plain pointer at 8: bit 63 clear, delta=0 (end), target=0x7FFF_1000_0000
    let p1 = 0x0000_0000_1000_0000u64;
    page[0..8].copy_from_slice(&p0.to_le_bytes());
    page[8..16].copy_from_slice(&p1.to_le_bytes());

    let res = rebase_page_v3(&mut page, &info, 0, 0x20_0000).unwrap();
    assert_eq!(res.len(), 2);
    assert_eq!(res[0], (0, true, 0x7FFF_0020_1234));
    assert_eq!(res[1], (8, false, 0x0000_0000_1020_0000));
}

#[test]
fn rejects_invalid_magic_and_mapping_slide_parse() {
    let mut bad = make_cache_header(DYLD_MAGIC_X86_64, 0, DYLD_CACHE_TYPE_PRODUCTION);
    bad[0] = b'X';
    assert_eq!(DyldCacheHeader::parse(&bad), Err(DyldCacheError::InvalidMagic));

    let slide_map = vec![0u8; DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE];
    let parsed = DyldCacheMappingAndSlideInfo::parse(&slide_map).unwrap();
    assert_eq!(parsed.flags, 0);
}
