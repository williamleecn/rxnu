#![forbid(unsafe_code)]

use rxnu_hfsplus::mdb_wrapper_fsck_spec::{
    resolve_embedded_hfsplus_byte_window, validate_hfsplus_volume_header_512,
    HfsMasterDirectoryBlockWire, MdbFsckError, MountReadiness, HFSX_SIG_WORD, HFSX_VERSION,
    HFS_MDB_SIG_WORD, HFS_MDB_WIRE_SIZE, HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION,
    HFS_VOL_BOOT_INCONSISTENT_MASK, HFS_VOL_JOURNALED_MASK, HFS_VOL_UNMOUNTED_MASK,
};

fn build_vh_512(sig: u16, ver: u16, attrs: u32, block_size: u32, total: u32, free: u32) -> [u8; 512] {
    let mut vh = [0u8; 512];
    vh[0..2].copy_from_slice(&sig.to_be_bytes());
    vh[2..4].copy_from_slice(&ver.to_be_bytes());
    vh[4..8].copy_from_slice(&attrs.to_be_bytes());
    vh[40..44].copy_from_slice(&block_size.to_be_bytes());
    vh[44..48].copy_from_slice(&total.to_be_bytes());
    vh[48..52].copy_from_slice(&free.to_be_bytes());
    vh
}

#[test]
fn test_mdb_wrapper_roundtrip_and_embedded_window() {
    let mdb = HfsMasterDirectoryBlockWire {
        dr_sig_word: HFS_MDB_SIG_WORD,
        dr_cr_date: 3_000_000_000,
        dr_ls_mod: 3_000_000_100,
        dr_atrb: 0x0100,
        dr_nm_fls: 2,
        dr_al_blk_siz: 4096,
        dr_al_bl_st: 16,
        dr_embed_sig_word: HFS_PLUS_SIG_WORD,
        dr_embed_extent_start_block: 32,
        dr_embed_extent_block_count: 1024,
    };
    let wire = mdb.encode_be();
    assert_eq!(wire.len(), HFS_MDB_WIRE_SIZE);
    assert_eq!(wire.len(), 162);
    let decoded = HfsMasterDirectoryBlockWire::decode_be(&wire).expect("decode mdb");
    assert_eq!(decoded, mdb);

    let (off, len) = resolve_embedded_hfsplus_byte_window(&decoded).expect("window");
    assert_eq!(off, 16 * 512 + 32 * 4096);
    assert_eq!(len, 1024 * 4096);
}

#[test]
fn test_mdb_wrapper_rejects_bad_signature_and_zero_geometry() {
    let bad_sig = HfsMasterDirectoryBlockWire {
        dr_sig_word: 0x1234,
        dr_embed_sig_word: HFS_PLUS_SIG_WORD,
        dr_al_blk_siz: 4096,
        dr_embed_extent_block_count: 10,
        ..Default::default()
    };
    assert_eq!(
        resolve_embedded_hfsplus_byte_window(&bad_sig),
        Err(MdbFsckError::InvalidSignature)
    );

    let zero_cnt = HfsMasterDirectoryBlockWire {
        dr_sig_word: HFS_MDB_SIG_WORD,
        dr_embed_sig_word: HFS_PLUS_SIG_WORD,
        dr_al_blk_siz: 4096,
        dr_embed_extent_block_count: 0,
        ..Default::default()
    };
    assert_eq!(
        resolve_embedded_hfsplus_byte_window(&zero_cnt),
        Err(MdbFsckError::InvalidWrapperGeometry)
    );
}

#[test]
fn test_fsck_vh_readiness_states() {
    let clean = build_vh_512(
        HFS_PLUS_SIG_WORD,
        HFS_PLUS_VERSION,
        HFS_VOL_UNMOUNTED_MASK,
        4096,
        1024,
        512,
    );
    let r = validate_hfsplus_volume_header_512(&clean, 1024 * 4096).expect("clean");
    assert_eq!(r.readiness, MountReadiness::CleanReadWrite);

    let replay = build_vh_512(
        HFSX_SIG_WORD,
        HFSX_VERSION,
        HFS_VOL_JOURNALED_MASK,
        4096,
        1024,
        512,
    );
    let r2 = validate_hfsplus_volume_header_512(&replay, 1024 * 4096).expect("replay");
    assert_eq!(r2.readiness, MountReadiness::NeedsJournalReplay);

    let dirty = build_vh_512(
        HFS_PLUS_SIG_WORD,
        HFS_PLUS_VERSION,
        HFS_VOL_UNMOUNTED_MASK | HFS_VOL_BOOT_INCONSISTENT_MASK,
        4096,
        1024,
        512,
    );
    let r3 = validate_hfsplus_volume_header_512(&dirty, 1024 * 4096).expect("dirty");
    assert_eq!(r3.readiness, MountReadiness::DirtyRequiresFsck);
}

#[test]
fn test_fsck_vh_rejects_invalid_block_size_and_counts() {
    let bad_bs = build_vh_512(HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION, HFS_VOL_UNMOUNTED_MASK, 3000, 100, 10);
    assert_eq!(
        validate_hfsplus_volume_header_512(&bad_bs, 1024 * 1024),
        Err(MdbFsckError::InvalidBlockSize)
    );

    let bad_free = build_vh_512(HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION, HFS_VOL_UNMOUNTED_MASK, 4096, 100, 101);
    assert_eq!(
        validate_hfsplus_volume_header_512(&bad_free, 1024 * 1024),
        Err(MdbFsckError::InvalidFreeCount)
    );

    let exceeds = build_vh_512(HFS_PLUS_SIG_WORD, HFS_PLUS_VERSION, HFS_VOL_UNMOUNTED_MASK, 4096, 1000, 500);
    assert_eq!(
        validate_hfsplus_volume_header_512(&exceeds, 4096 * 999),
        Err(MdbFsckError::ExceedsPartition)
    );
}

#[test]
fn test_fsck_vh_rejects_oob_special_fork_extent() {
    let mut vh = build_vh_512(
        HFS_PLUS_SIG_WORD,
        HFS_PLUS_VERSION,
        HFS_VOL_UNMOUNTED_MASK,
        4096,
        100,
        50,
    );
    // CatalogFile fork starts at +272; first extent descriptor at +272+16 = +288.
    vh[288..292].copy_from_slice(&95u32.to_be_bytes());
    vh[292..296].copy_from_slice(&10u32.to_be_bytes()); // 95 + 10 = 105 > 100
    assert_eq!(
        validate_hfsplus_volume_header_512(&vh, 100 * 4096),
        Err(MdbFsckError::ExtentOutOfBounds)
    );
}
