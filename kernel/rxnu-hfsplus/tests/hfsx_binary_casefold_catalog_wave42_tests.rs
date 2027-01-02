#![forbid(unsafe_code)]

use rxnu_hfsplus::hfsx_binary_casefold_catalog_spec::*;

fn make_vh(sig: u16, ver: u16) -> [u8; 4] {
    let sb = sig.to_be_bytes();
    let vb = ver.to_be_bytes();
    [sb[0], sb[1], vb[0], vb[1]]
}

fn make_bthdr(key_compare_type: u8) -> [u8; 40] {
    let mut buf = [0u8; 40];
    buf[BT_HEADER_KEY_COMPARE_TYPE_OFFSET] = key_compare_type;
    buf
}

#[test]
fn test_volume_header_mode_distinguishes_hfs_plus_and_hfsx() {
    assert_eq!(
        parse_volume_header_mode(&make_vh(HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION), &make_bthdr(HFSX_CASE_FOLDING)),
        Ok(HfsVolumeMode::HfsPlusCaseInsensitive)
    );
    assert_eq!(
        parse_volume_header_mode(&make_vh(HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION), &make_bthdr(HFSX_BINARY_COMPARE)),
        Err(HfsxCatalogError::HfsPlusCannotUseBinaryCompare)
    );
    assert_eq!(
        parse_volume_header_mode(&make_vh(HFSX_SIGNATURE, HFSX_VERSION), &make_bthdr(HFSX_BINARY_COMPARE)),
        Ok(HfsVolumeMode::HfsxCaseSensitive)
    );
    assert_eq!(
        parse_volume_header_mode(&make_vh(HFSX_SIGNATURE, HFSX_VERSION), &make_bthdr(HFSX_CASE_FOLDING)),
        Ok(HfsVolumeMode::HfsxCaseInsensitive)
    );
}

#[test]
fn test_hfsx_0xbc_allows_makefile_coexistence() {
    let mut cat = HfsxCatalogEngine::new(HfsVolumeMode::HfsxCaseSensitive);
    cat.insert_file(CNID_ROOT_FOLDER, "Makefile", 100).expect("Makefile");
    cat.insert_file(CNID_ROOT_FOLDER, "makefile", 101).expect("makefile");

    assert_eq!(cat.lookup_child(CNID_ROOT_FOLDER, "Makefile").unwrap().cnid, 100);
    assert_eq!(cat.lookup_child(CNID_ROOT_FOLDER, "makefile").unwrap().cnid, 101);
    assert!(cat.lookup_child(CNID_ROOT_FOLDER, "MAKEFILE").is_none());
}

#[test]
fn test_0xcf_rejects_case_colliding_siblings() {
    let mut cat = HfsxCatalogEngine::new(HfsVolumeMode::HfsPlusCaseInsensitive);
    cat.insert_file(CNID_ROOT_FOLDER, "Makefile", 100).expect("Makefile");
    assert_eq!(
        cat.insert_file(CNID_ROOT_FOLDER, "makefile", 101),
        Err(HfsxCatalogError::DuplicateEntry)
    );
    assert_eq!(cat.lookup_child(CNID_ROOT_FOLDER, "MAKEFILE").unwrap().cnid, 100);
}

#[test]
fn test_resolve_hfsx_full_kernel_path() {
    let mut cat = HfsxCatalogEngine::new(HfsVolumeMode::HfsxCaseSensitive);
    cat.insert_folder(CNID_ROOT_FOLDER, "System", 16).unwrap();
    cat.insert_folder(16, "Library", 17).unwrap();
    cat.insert_folder(17, "Kernels", 18).unwrap();
    cat.insert_file(18, "kernel", 19).unwrap();

    let entry = cat.resolve_hfsx_path("/System/Library/Kernels/kernel").expect("found");
    assert_eq!(entry.cnid, 19);
    assert_eq!(entry.kind, HfsxEntryKind::File);
    assert_eq!(
        cat.resolve_hfsx_path("/system/library/kernels/kernel"),
        Err(HfsxCatalogError::NotFound)
    );
}

#[test]
fn test_invalid_paths_and_not_a_directory() {
    let mut cat = HfsxCatalogEngine::new(HfsVolumeMode::HfsxCaseInsensitive);
    cat.insert_file(CNID_ROOT_FOLDER, "file.txt", 20).unwrap();
    assert_eq!(cat.resolve_hfsx_path("relative/path"), Err(HfsxCatalogError::InvalidPath));
    assert_eq!(
        cat.resolve_hfsx_path("/file.txt/child"),
        Err(HfsxCatalogError::NotADirectory)
    );
    assert_eq!(cat.resolve_hfsx_path("/").unwrap().cnid, CNID_ROOT_FOLDER);
}
