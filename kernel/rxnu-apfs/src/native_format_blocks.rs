#![forbid(unsafe_code)]

//! Native Apple APFS Volume Superblock (`apfs_superblock_t`), OMAP Key/Value & Deterministic UUID Builders.

use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::{fletcher64_apfs, sign_obj_block, wr_u16, wr_u32, wr_u64};

pub struct ApsbParams<'a> {
    pub oid: u64,
    pub xid: u64,
    pub fs_index: u32,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub fs_alloc_count: u64,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub next_obj_id: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub num_other: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub vol_uuid: [u8; 16],
    pub create_time: u64,
    pub last_mod_time: u64,
    pub formatted_by_xid: u64,
    pub volname: &'a str,
    pub next_doc_id: u32,
    pub role: u16,
    pub vol_group_id: [u8; 16],
}

pub fn build_apsb_block(p: &ApsbParams<'_>) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BLOCK_SIZE];
    wr_u32(&mut blk, 0x20, APFS_MAGIC);
    wr_u32(&mut blk, 0x24, p.fs_index);
    wr_u64(&mut blk, 0x28, p.features);
    wr_u64(&mut blk, 0x30, p.ro_compat_features);
    wr_u64(&mut blk, 0x38, p.incompat_features);
    wr_u64(&mut blk, 0x40, p.last_mod_time); // unmount_time
    wr_u64(&mut blk, 0x58, p.fs_alloc_count);

    // wrapped_meta_crypto_state_t (+0x60..+0x74, unencrypted class F = 6)
    wr_u16(&mut blk, 0x60, 5); // major_version
    wr_u16(&mut blk, 0x62, 0); // minor_version
    wr_u32(&mut blk, 0x64, 0); // cpflags
    wr_u32(&mut blk, 0x68, 6); // persistent_class (PROTECTION_CLASS_F / unencrypted)
    wr_u32(&mut blk, 0x6C, 0x1843_0065); // key_os_version
    wr_u16(&mut blk, 0x70, 1); // key_revision

    wr_u32(&mut blk, 0x74, OBJECT_TYPE_BTREE_VIRT);
    wr_u32(&mut blk, 0x78, OBJECT_TYPE_BTREE_PHYS);
    wr_u32(&mut blk, 0x7C, OBJECT_TYPE_BTREE_PHYS);
    wr_u64(&mut blk, 0x80, p.omap_oid);
    wr_u64(&mut blk, 0x88, p.root_tree_oid);
    wr_u64(&mut blk, 0x90, p.extentref_tree_oid);
    wr_u64(&mut blk, 0x98, p.snap_meta_tree_oid);
    wr_u64(&mut blk, 0xB0, p.next_obj_id);
    wr_u64(&mut blk, 0xB8, p.num_files);
    wr_u64(&mut blk, 0xC0, p.num_directories);
    wr_u64(&mut blk, 0xC8, p.num_symlinks);
    wr_u64(&mut blk, 0xD0, p.num_other);
    wr_u64(&mut blk, 0xD8, 0); // num_snapshots
    wr_u64(&mut blk, 0xE0, p.total_blocks_alloced);
    wr_u64(&mut blk, 0xE8, p.total_blocks_freed);

    blk[0xF0..0x100].copy_from_slice(&p.vol_uuid);
    wr_u64(&mut blk, 0x100, p.last_mod_time);
    wr_u64(&mut blk, 0x108, APFS_FS_UNENCRYPTED);

    let fmt_id = b"rxnu-apfs (1.0)";
    blk[0x110..0x110 + fmt_id.len()].copy_from_slice(fmt_id);
    wr_u64(&mut blk, 0x130, p.create_time);
    wr_u64(&mut blk, 0x138, p.formatted_by_xid);

    blk[0x140..0x140 + fmt_id.len()].copy_from_slice(fmt_id);
    wr_u64(&mut blk, 0x160, p.last_mod_time);
    wr_u64(&mut blk, 0x168, p.xid);

    let name_bytes = p.volname.as_bytes();
    let n = name_bytes.len().min(APSB_VOLNAME_LEN - 1);
    blk[APSB_VOLNAME_OFFSET..APSB_VOLNAME_OFFSET + n].copy_from_slice(&name_bytes[..n]);
    wr_u32(&mut blk, 0x3C0, p.next_doc_id);
    wr_u16(&mut blk, APSB_ROLE_OFFSET, p.role);
    blk[0x3F0..0x400].copy_from_slice(&p.vol_group_id);

    sign_obj_block(&mut blk, p.oid, p.xid, OBJECT_TYPE_FS, 0);
    blk
}

pub fn encode_omap_kv(oid: u64, xid: u64, paddr: u64, size: u32) -> (Vec<u8>, Vec<u8>) {
    let mut k = vec![0u8; 16];
    wr_u64(&mut k, 0, oid);
    wr_u64(&mut k, 8, xid);
    let mut v = vec![0u8; 16];
    wr_u32(&mut v, 0, 0); // flags
    wr_u32(&mut v, 4, size);
    wr_u64(&mut v, 8, paddr);
    (k, v)
}

pub(super) fn make_deterministic_uuid(seed_hi: u64, seed_lo: u64) -> [u8; 16] {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&seed_hi.to_le_bytes());
    raw[8..16].copy_from_slice(&seed_lo.to_le_bytes());
    raw[16..24].copy_from_slice(&(seed_hi ^ 0xA5A5_5A5A_1234_5678).to_le_bytes());
    raw[24..32].copy_from_slice(&(seed_lo.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    let h1 = fletcher64_apfs(&raw);
    let h2 = fletcher64_apfs(&raw[4..]);
    let mut u = [0u8; 16];
    u[0..8].copy_from_slice(&h1.to_le_bytes());
    u[8..16].copy_from_slice(&h2.to_le_bytes());
    // RFC 4122 v4 UUID bits
    u[6] = (u[6] & 0x0F) | 0x40;
    u[8] = (u[8] & 0x3F) | 0x80;
    u
}
