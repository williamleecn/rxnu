#![forbid(unsafe_code)]

//! Wave 5 Track 5: 16-Shard Cache-Aligned Code-Signature & Universal Fat Slice Cache Tests.

use rxnu_bsd::codesign::{
    build_macho_cs_superblob, MachOCodeSignature, CS_ADHOC, CS_CDHASH_LEN, CS_OPS_CDHASH,
    CS_OPS_DER_ENTITLEMENTS_BLOB, CS_OPS_ENTITLEMENTS_BLOB, CS_OPS_VALIDATION_CATEGORY,
    CS_RUNTIME, LC_CODE_SIGNATURE,
};
use rxnu_bsd::mach_fat::{
    build_universal_fat_macho, fat_slice_cache_hits, query_x86_64_slice_range,
    select_x86_64_fat_slice, unwrap_fat_macho_source, CPU_SUBTYPE_ARM64_ALL,
    CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_64_H, CPU_TYPE_ARM64, FAT_MAGIC, FAT_MAGIC_64,
};
use rxnu_bsd::macho::CPU_TYPE_X86_64;
use rxnu_bsd::vfs::RamFs;
use std::sync::Arc;
use std::thread;

fn build_signed_macho(identity: &str, seed_byte: u8, xml_ent: &[u8], der_ent: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 8192];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    img[8..12].copy_from_slice(&CPU_SUBTYPE_X86_64_ALL.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes());
    img[16..20].copy_from_slice(&3u32.to_le_bytes());
    img[20..24].copy_from_slice(&(72u32 + 24 + 16).to_le_bytes());

    img[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    img[36..40].copy_from_slice(&72u32.to_le_bytes());
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&8192u64.to_le_bytes());
    img[72..80].copy_from_slice(&0u64.to_le_bytes());
    img[80..88].copy_from_slice(&8192u64.to_le_bytes());
    img[88..92].copy_from_slice(&5u32.to_le_bytes());
    img[92..96].copy_from_slice(&5u32.to_le_bytes());

    img[104..108].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    img[108..112].copy_from_slice(&24u32.to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    img[0x1000] = 0xC3;
    img[0x1001] = seed_byte;

    let sig_off = 8192u32;
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&sig_off.to_le_bytes());
    let prov = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob(
        &img,
        identity,
        12,
        CS_ADHOC | CS_RUNTIME,
        Some(xml_ent),
        Some(der_ent),
    );
    assert_eq!(final_sb.len(), prov.len());
    img.extend_from_slice(&final_sb);
    img
}

#[test]
fn concurrent_extract_and_page_hash_caching_across_32_plus_files() {
    const FILE_COUNT: usize = 48;
    const THREADS: usize = 8;

    let xml_ent =
        br#"<?xml version="1.0"?><plist><dict><key>org.rxnu.wave5</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x0b\x0c\x09wave5-der";

    let vfs = RamFs::new(false);
    let mut expected: Vec<(String, String, [u8; CS_CDHASH_LEN], Arc<dyn rxnu_mach::vm::FilePageSource>)> =
        Vec::with_capacity(FILE_COUNT);

    for i in 0..FILE_COUNT {
        let path = format!("/bin/w5_cs_{i:02}");
        let identity = format!("org.rxnu.wave5.bin{i:02}");
        let img = build_signed_macho(&identity, i as u8, xml_ent, der_ent);
        vfs.insert_file_with_mode(&path, 0o100755, img).unwrap();
        let src = vfs.open_file_page_source(&path).unwrap();
        let baseline = MachOCodeSignature::verify_page0_and_extract(&src, true).unwrap();
        assert_eq!(baseline.identity, identity);
        expected.push((path, identity, baseline.cdhash, src));
    }

    let mut bad = build_signed_macho("org.rxnu.wave5.tampered", 0xEE, xml_ent, der_ent);
    bad[0x1000] ^= 0xFF;
    vfs.insert_file_with_mode("/bin/w5_cs_tampered", 0o100755, bad)
        .unwrap();
    let bad_src = vfs.open_file_page_source("/bin/w5_cs_tampered").unwrap();
    let bad_cs = MachOCodeSignature::extract_from_source(&bad_src, true).unwrap();
    assert!(bad_cs.verify_all_source_pages(&bad_src).is_err());

    let expected = Arc::new(expected);
    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let exp = Arc::clone(&expected);
        handles.push(thread::spawn(move || {
            for step in 0..(FILE_COUNT * 2) {
                let idx = (step + t * 7) % FILE_COUNT;
                let (_, ref identity, expected_cdhash, ref src) = exp[idx];
                let cs = MachOCodeSignature::verify_page0_and_extract(src, true)
                    .expect("valid signed binary must verify");
                assert_eq!(cs.identity, *identity);
                assert_eq!(cs.cdhash, expected_cdhash);
                assert!(cs.xml_entitlements_blob.is_some());
                assert!(cs.der_entitlements_blob.is_some());
                let verified_pages = cs
                    .verify_all_source_pages(src)
                    .expect("all pages must verify cleanly");
                assert!(verified_pages >= 2);
                let cached = MachOCodeSignature::extract_from_source(src, true).unwrap();
                assert_eq!(cached.cdhash, expected_cdhash);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[test]
fn concurrent_fat32_and_fat64_slice_selection_and_caching() {
    const FILE_COUNT: usize = 36;
    const THREADS: usize = 8;

    let xml_ent =
        br#"<?xml version="1.0"?><plist><dict><key>org.rxnu.fat.wave5</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x09\x0c\x07fat-der";
    let arm64_stub = vec![0xAAu8; 4096];

    let vfs = RamFs::new(false);
    let mut items = Vec::with_capacity(FILE_COUNT);

    for i in 0..FILE_COUNT {
        let use_fat64 = (i % 2) == 1;
        let prefer_h = (i % 3) == 0;
        let path = format!("/bin/w5_fat_{i:02}");
        let all_id = format!("org.rxnu.wave5.fat{i:02}.all");
        let x86_all = build_signed_macho(&all_id, i as u8, xml_ent, der_ent);

        let (expected_subtype, expected_id, fat_bytes) = if prefer_h {
            let h_id = format!("org.rxnu.wave5.fat{i:02}.haswell");
            let x86_h = build_signed_macho(&h_id, (i as u8).wrapping_add(0x40), xml_ent, der_ent);
            let bytes = build_universal_fat_macho(
                &[
                    (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &arm64_stub),
                    (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &x86_all),
                    (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, &x86_h),
                ],
                use_fat64,
            );
            (CPU_SUBTYPE_X86_64_H, h_id, bytes)
        } else {
            let bytes = build_universal_fat_macho(
                &[
                    (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &arm64_stub),
                    (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &x86_all),
                ],
                use_fat64,
            );
            (CPU_SUBTYPE_X86_64_ALL, all_id, bytes)
        };

        let expected_magic = if use_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
        assert_eq!(u32::from_be_bytes(fat_bytes[0..4].try_into().unwrap()), expected_magic);

        let direct = select_x86_64_fat_slice(&fat_bytes, fat_bytes.len() as u64)
            .unwrap()
            .expect("universal binary must yield x86_64 slice");
        assert_eq!(direct.cpusubtype, expected_subtype);

        vfs.insert_file_with_mode(&path, 0o100755, fat_bytes)
            .unwrap();
        let src = vfs.open_file_page_source(&path).unwrap();
        items.push((src, direct.offset, expected_subtype, expected_id));
    }

    let hits_before = fat_slice_cache_hits();
    let items = Arc::new(items);
    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let items = Arc::clone(&items);
        handles.push(thread::spawn(move || {
            for step in 0..(FILE_COUNT * 3) {
                let idx = (step + t * 5) % FILE_COUNT;
                let (ref src, expected_off, expected_subtype, ref expected_id) = items[idx];
                let sl = query_x86_64_slice_range(src)
                    .unwrap()
                    .expect("cached fat slice must exist");
                assert_eq!(sl.offset, expected_off);
                assert_eq!(sl.cpusubtype, expected_subtype);

                let unwrapped = unwrap_fat_macho_source(Arc::clone(src)).unwrap();
                assert!(unwrapped.file_len() >= 8192);

                let cs = MachOCodeSignature::verify_page0_and_extract(src, true)
                    .expect("fat slice code signature must verify");
                assert_eq!(cs.identity, *expected_id);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let hits_after = fat_slice_cache_hits();
    assert!(
        hits_after > hits_before,
        "expected fat slice cache hits to increase (before={hits_before}, after={hits_after})"
    );
}

#[test]
fn wave4_cs_ops_constants_and_superblob_metadata_preserved() {
    assert_eq!(CS_OPS_CDHASH, 5);
    assert_eq!(CS_OPS_ENTITLEMENTS_BLOB, 7);
    assert_eq!(CS_OPS_DER_ENTITLEMENTS_BLOB, 16);
    assert_eq!(CS_OPS_VALIDATION_CATEGORY, 17);

    let xml_ent =
        br#"<?xml version="1.0"?><plist><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#;
    let der_ent = b"\x30\x0c\x0c\x0asandbox-v1";
    let img = build_signed_macho("com.apple.wave5.meta", 0x5A, xml_ent, der_ent);
    let (sig_off, sig_len) =
        MachOCodeSignature::find_lc_code_signature(&img).expect("LC_CODE_SIGNATURE missing");
    let blob = &img[sig_off as usize..sig_off as usize + sig_len];
    let parsed = MachOCodeSignature::parse_superblob(blob, true).unwrap();
    assert_eq!(parsed.identity, "com.apple.wave5.meta");
    assert_eq!(parsed.cdhash.len(), CS_CDHASH_LEN);
    assert!(parsed.xml_entitlements_blob.is_some());
    assert!(parsed.der_entitlements_blob.is_some());
}
