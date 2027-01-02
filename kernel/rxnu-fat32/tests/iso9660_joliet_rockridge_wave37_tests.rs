#![forbid(unsafe_code)]

use rxnu_fat32::iso9660_eltorito_spec::encode_both_endian_u32;
use rxnu_fat32::iso9660_joliet_rockridge_spec::{
    decode_joliet_name, encode_joliet_svd_2048, encode_susp_nm, encode_susp_px,
    parse_joliet_svd_2048, parse_susp_entries, parse_susp_with_ce, reassemble_nm_name,
    reassemble_sl_target, JolietLevel, JolietSvd, RockRidgeEntry, RR_NM_CONTINUE,
    RR_SL_COMP_CURRENT, RR_SL_COMP_PARENT, RR_SL_COMP_ROOT, SUSP_MAX_CE_HOPS,
};

#[test]
fn joliet_svd_roundtrip_and_levels() {
    for level in [JolietLevel::Level1, JolietLevel::Level2, JolietLevel::Level3] {
        let svd = JolietSvd {
            level,
            volume_id: String::from("MacOS_日本語"),
            volume_space_size: 4096,
            logical_block_size: 2048,
        };
        let block = encode_joliet_svd_2048(&svd);
        let parsed = parse_joliet_svd_2048(&block).expect("valid Joliet SVD");
        assert_eq!(parsed, svd);
    }
}

#[test]
fn joliet_name_decodes_utf16be_and_strips_version_suffix() {
    let name: Vec<u8> = "Installer_v2.dmg;1"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    assert_eq!(decode_joliet_name(&name).as_deref(), Some("Installer_v2.dmg"));

    let no_ver: Vec<u8> = "README.MD"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    assert_eq!(decode_joliet_name(&no_ver).as_deref(), Some("README.MD"));
    assert_eq!(decode_joliet_name(&[0x00]), None); // odd byte length
}

#[test]
fn susp_px_and_continued_nm_roundtrip() {
    let mut sua = Vec::new();
    sua.extend_from_slice(&encode_susp_px(0o100755, 1, 501, 20, 42));
    sua.extend_from_slice(&encode_susp_nm(RR_NM_CONTINUE, b"very_long_"));
    sua.extend_from_slice(&encode_susp_nm(0, b"posix_name.bin"));

    let entries = parse_susp_entries(&sua);
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries[0],
        RockRidgeEntry::Px {
            mode: 0o100755,
            nlink: 1,
            uid: 501,
            gid: 20,
            ino: 42,
        }
    );
    assert_eq!(
        reassemble_nm_name(&entries).as_deref(),
        Some("very_long_posix_name.bin")
    );
}

#[test]
fn susp_sl_symlink_reassembly_root_parent_current() {
    // Build SL body: /usr/../local/./bin
    let mut body = vec![0u8]; // SL flags
    // ROOT
    body.extend_from_slice(&[RR_SL_COMP_ROOT, 0]);
    // "usr"
    body.extend_from_slice(&[0, 3]);
    body.extend_from_slice(b"usr");
    // PARENT
    body.extend_from_slice(&[RR_SL_COMP_PARENT, 0]);
    // "local"
    body.extend_from_slice(&[0, 5]);
    body.extend_from_slice(b"local");
    // CURRENT
    body.extend_from_slice(&[RR_SL_COMP_CURRENT, 0]);
    // "bin"
    body.extend_from_slice(&[0, 3]);
    body.extend_from_slice(b"bin");

    let mut sua = Vec::new();
    sua.extend_from_slice(b"SL");
    sua.push((4 + body.len()) as u8);
    sua.push(1);
    sua.extend_from_slice(&body);

    let entries = parse_susp_entries(&sua);
    assert_eq!(
        reassemble_sl_target(&entries).as_deref(),
        Some("/usr/../local/./bin")
    );
}

#[test]
fn susp_ce_continuation_follows_hops_and_guards_cycles() {
    let make_ce = |block: u32| {
        let mut e = Vec::new();
        e.extend_from_slice(b"CE");
        e.push(28);
        e.push(1);
        e.extend_from_slice(&encode_both_endian_u32(block));
        e.extend_from_slice(&encode_both_endian_u32(0));
        e.extend_from_slice(&encode_both_endian_u32(28));
        e
    };

    // Cyclic CE chain must stop after SUSP_MAX_CE_HOPS.
    let mut calls = 0usize;
    let cyclic = parse_susp_with_ce(&make_ce(100), |_, _, _| {
        calls += 1;
        Some(make_ce(100))
    });
    assert_eq!(calls, SUSP_MAX_CE_HOPS);
    assert_eq!(cyclic.len(), SUSP_MAX_CE_HOPS + 1);

    // Valid SP + CE -> NM chain.
    let mut sp_ce = vec![b'S', b'P', 7, 1, 0xBE, 0xEF, 0];
    sp_ce.extend_from_slice(&make_ce(200));
    let resolved = parse_susp_with_ce(&sp_ce, |blk, _, _| {
        assert_eq!(blk, 200);
        Some(encode_susp_nm(0, b"chained.txt"))
    });
    assert_eq!(reassemble_nm_name(&resolved).as_deref(), Some("chained.txt"));
}
