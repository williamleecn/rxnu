#![forbid(unsafe_code)]

use rxnu_fat32::ext4_extent_tree_readonly_spec::*;

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_extent_header(buf: &mut [u8], entries: u16, max: u16, depth: u16) {
    write_u16(buf, 0, EXT4_EXT_MAGIC);
    write_u16(buf, 2, entries);
    write_u16(buf, 4, max);
    write_u16(buf, 6, depth);
    write_u32(buf, 8, 1);
}

fn write_extent_idx(buf: &mut [u8], ei_block: u32, ei_leaf: u64) {
    write_u32(buf, 0, ei_block);
    write_u32(buf, 4, (ei_leaf & 0xFFFF_FFFF) as u32);
    write_u16(buf, 8, ((ei_leaf >> 32) & 0xFFFF) as u16);
    write_u16(buf, 10, 0);
}

fn write_extent_leaf(buf: &mut [u8], ee_block: u32, ee_len_raw: u16, ee_start: u64) {
    write_u32(buf, 0, ee_block);
    write_u16(buf, 4, ee_len_raw);
    write_u16(buf, 6, ((ee_start >> 32) & 0xFFFF) as u16);
    write_u32(buf, 8, (ee_start & 0xFFFF_FFFF) as u32);
}

fn write_dir_entry(buf: &mut [u8], off: usize, ino: u32, rec_len: u16, ft: u8, name: &[u8]) -> usize {
    write_u32(buf, off, ino);
    write_u16(buf, off + 4, rec_len);
    buf[off + 6] = name.len() as u8;
    buf[off + 7] = ft;
    buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
    off + rec_len as usize
}

/// Builds a synthetic 4 KiB-block 64-bit ext4 image (16 blocks = 64 KiB):
/// - Block 0: boot + superblock at offset 1024
/// - Block 1: 64-byte group descriptor table (inode table at block 2)
/// - Block 2: inode table (256-byte inodes)
/// - Block 3: root dir (ino 2) -> `.`, `..`, `etc` (ino 12), `sparse.bin` (ino 14)
/// - Block 4: `/etc` dir (ino 12) -> `.`, `..`, `os-release` (ino 13)
/// - Block 5: `/etc/os-release` data (extent depth 0)
/// - Block 6: leaf extent node for `sparse.bin` (depth 1 -> 0)
/// - Block 7: data for `sparse.bin` logical block 0
/// - Block 8: data for `sparse.bin` logical block 3
fn build_synthetic_ext4_image() -> Vec<u8> {
    let bs = 4096usize;
    let mut img = vec![0u8; bs * 16];

    // Superblock at offset 1024
    let sb = &mut img[EXT4_SUPER_OFFSET..EXT4_SUPER_OFFSET + EXT4_SUPER_SIZE];
    write_u32(sb, 0x00, 32); // s_inodes_count
    write_u32(sb, 0x04, 16); // s_blocks_count_lo
    write_u32(sb, 0x14, 0);  // s_first_data_block (0 for 4K blocks)
    write_u32(sb, 0x18, 2);  // s_log_block_size -> 4096
    write_u32(sb, 0x20, 32768); // s_blocks_per_group
    write_u32(sb, 0x28, 32); // s_inodes_per_group
    write_u16(sb, 0x38, EXT4_SUPER_MAGIC);
    write_u32(sb, 0x4C, 1);  // s_rev_level = dynamic
    write_u16(sb, 0x58, 256); // s_inode_size
    write_u32(
        sb,
        0x60,
        EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS | EXT4_FEATURE_INCOMPAT_64BIT,
    );
    sb[0x68..0x78].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    sb[0x78..0x82].copy_from_slice(b"RXNU_EXT4\0");
    write_u16(sb, 0xFE, 64); // s_desc_size
    write_u32(sb, 0x150, 0); // s_blocks_count_hi

    // Group Descriptor 0 at block 1
    let gd = &mut img[bs..bs + 64];
    write_u32(gd, 0x08, 2); // bg_inode_table_lo = block 2
    write_u16(gd, 0x0C, 5); // bg_free_blocks_count_lo
    write_u16(gd, 0x0E, 10); // bg_free_inodes_count_lo
    write_u16(gd, 0x10, 2); // bg_used_dirs_count_lo

    // Helper to write inode
    let put_inode = |img: &mut [u8], ino: u32, mode: u16, size: u64, ext_fn: &dyn Fn(&mut [u8])| {
        let off = 2 * bs + ((ino - 1) as usize) * 256;
        let raw = &mut img[off..off + 256];
        write_u16(raw, 0x00, mode);
        write_u32(raw, 0x04, (size & 0xFFFF_FFFF) as u32);
        write_u32(raw, 0x20, EXT4_EXTENTS_FL);
        write_u32(raw, 0x6C, ((size >> 32) & 0xFFFF_FFFF) as u32);
        ext_fn(&mut raw[0x28..0x64]);
    };

    // Inode 2: root directory -> block 3
    put_inode(&mut img, 2, EXT4_S_IFDIR | 0o755, bs as u64, &|b| {
        write_extent_header(b, 1, 4, 0);
        write_extent_leaf(&mut b[12..24], 0, 1, 3);
    });
    // Root dir entries at block 3
    let rdir = &mut img[3 * bs..4 * bs];
    let p = write_dir_entry(rdir, 0, 2, 12, EXT4_FT_DIR, b".");
    let p = write_dir_entry(rdir, p, 2, 12, EXT4_FT_DIR, b"..");
    let p = write_dir_entry(rdir, p, 12, 12, EXT4_FT_DIR, b"etc");
    let p = write_dir_entry(rdir, p, 0, 16, EXT4_FT_UNKNOWN, b""); // deleted entry skipped
    write_dir_entry(rdir, p, 14, (bs - p) as u16, EXT4_FT_REG_FILE, b"sparse.bin");

    // Inode 12: /etc directory -> block 4
    put_inode(&mut img, 12, EXT4_S_IFDIR | 0o755, bs as u64, &|b| {
        write_extent_header(b, 1, 4, 0);
        write_extent_leaf(&mut b[12..24], 0, 1, 4);
    });
    let edir = &mut img[4 * bs..5 * bs];
    let p = write_dir_entry(edir, 0, 12, 12, EXT4_FT_DIR, b".");
    let p = write_dir_entry(edir, p, 2, 12, EXT4_FT_DIR, b"..");
    write_dir_entry(edir, p, 13, (bs - p) as u16, EXT4_FT_REG_FILE, b"os-release");

    // Inode 13: /etc/os-release -> block 5
    let os_rel = b"NAME=\"RXNU\"\nVERSION=\"45\"\n";
    put_inode(&mut img, 13, EXT4_S_IFREG | 0o644, os_rel.len() as u64, &|b| {
        write_extent_header(b, 1, 4, 0);
        write_extent_leaf(&mut b[12..24], 0, 1, 5);
    });
    img[5 * bs..5 * bs + os_rel.len()].copy_from_slice(os_rel);

    // Inode 14: /sparse.bin (depth 1 B-tree -> leaf block 6)
    // Logical 0 -> phys 7 ("HEAD")
    // Logical 1 -> unwritten (0x8001 -> zero-filled)
    // Logical 2 -> unmapped hole (zero-filled)
    // Logical 3 -> phys 8 ("TAIL")
    put_inode(&mut img, 14, EXT4_S_IFREG | 0o644, (bs * 4) as u64, &|b| {
        write_extent_header(b, 1, 4, 1);
        write_extent_idx(&mut b[12..24], 0, 6);
    });
    let leaf = &mut img[6 * bs..7 * bs];
    write_extent_header(leaf, 3, 340, 0);
    write_extent_leaf(&mut leaf[12..24], 0, 1, 7);
    write_extent_leaf(&mut leaf[24..36], 1, EXT4_EXTENT_UNWRITTEN_THRESHOLD + 1, 9);
    write_extent_leaf(&mut leaf[36..48], 3, 1, 8);
    img[7 * bs..7 * bs + 4].copy_from_slice(b"HEAD");
    img[8 * bs..8 * bs + 4].copy_from_slice(b"TAIL");

    let _ = write_u64;
    img
}

#[test]
fn test_parse_ext4_superblock_and_features() {
    let img = build_synthetic_ext4_image();
    let sb = parse_ext4_superblock(&img).expect("parse sb");
    assert_eq!(sb.s_magic, EXT4_SUPER_MAGIC);
    assert_eq!(sb.block_size(), 4096);
    assert_eq!(sb.s_inode_size, 256);
    assert_eq!(sb.desc_size(), 64);
    assert!(sb.has_extents());
    assert!(sb.has_64bit());
    assert!(sb.has_filetype());
    assert_eq!(sb.s_volume_name, "RXNU_EXT4");
    assert_eq!(sb.group_count(), 1);
}

#[test]
fn test_parse_ext4_group_desc_and_inode_lookup() {
    let img = build_synthetic_ext4_image();
    let sb = parse_ext4_superblock(&img).unwrap();
    let gd = parse_ext4_group_desc(&img, &sb, 0).expect("gd0");
    assert_eq!(gd.bg_inode_table, 2);
    assert_eq!(gd.bg_used_dirs_count, 2);

    let root = read_ext4_inode(&img, &sb, EXT4_ROOT_INO).expect("root inode");
    assert!(root.is_dir());
    assert!(root.uses_extents());
}

#[test]
fn test_resolve_ext4_path_nested_file() {
    let img = build_synthetic_ext4_image();
    let sb = parse_ext4_superblock(&img).unwrap();
    let data = read_ext4_file_by_path(&img, &sb, "/etc/os-release").expect("read os-release");
    assert_eq!(data, b"NAME=\"RXNU\"\nVERSION=\"45\"\n");
}

#[test]
fn test_multilevel_extent_tree_unwritten_and_hole() {
    let img = build_synthetic_ext4_image();
    let sb = parse_ext4_superblock(&img).unwrap();
    let ino = resolve_ext4_path(&img, &sb, "/sparse.bin").expect("sparse.bin");
    assert_eq!(resolve_extent_block(&img, &sb, &ino.i_block, 0), Ok(Ext4BlockMapping::Mapped { physical_block: 7 }));
    assert_eq!(resolve_extent_block(&img, &sb, &ino.i_block, 1), Ok(Ext4BlockMapping::Unwritten));
    assert_eq!(resolve_extent_block(&img, &sb, &ino.i_block, 2), Ok(Ext4BlockMapping::Hole));
    assert_eq!(resolve_extent_block(&img, &sb, &ino.i_block, 3), Ok(Ext4BlockMapping::Mapped { physical_block: 8 }));

    let data = read_ext4_inode_data(&img, &sb, &ino).expect("read sparse");
    assert_eq!(&data[0..4], b"HEAD");
    assert!(data[4096..8192].iter().all(|&b| b == 0));
    assert!(data[8192..12288].iter().all(|&b| b == 0));
    assert_eq!(&data[12288..12292], b"TAIL");
}

#[test]
fn test_ext4_rejects_bad_magic_and_missing_path() {
    let mut img = build_synthetic_ext4_image();
    img[EXT4_SUPER_OFFSET + 0x38] ^= 0xFF;
    assert_eq!(parse_ext4_superblock(&img), Err(Ext4Error::InvalidMagic));

    let good = build_synthetic_ext4_image();
    let sb = parse_ext4_superblock(&good).unwrap();
    assert_eq!(resolve_ext4_path(&good, &sb, "/etc/nope"), Err(Ext4Error::NotFound));
    assert_eq!(resolve_ext4_path(&good, &sb, "/etc/os-release/child"), Err(Ext4Error::NotADirectory));
}

#[test]
fn test_ext4_extent_header_rejects_bad_magic_and_depth() {
    let mut bad_magic = [0u8; 12];
    write_u16(&mut bad_magic, 0, 0x1234);
    assert_eq!(parse_extent_header(&bad_magic), Err(Ext4Error::InvalidExtentMagic));

    let mut bad_depth = [0u8; 12];
    write_extent_header(&mut bad_depth, 0, 4, 6);
    assert_eq!(parse_extent_header(&bad_depth), Err(Ext4Error::ExtentDepthTooDeep));
}
