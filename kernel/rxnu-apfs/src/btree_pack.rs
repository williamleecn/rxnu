//! APFS Fletcher-64 Checksum & Multi-Leaf B-Tree Record Packing Helpers.

use super::*;

/// Computes the exact APFS Fletcher-64 checksum over `data` (normally `&block[8..4096]`).
pub fn fletcher64_apfs(data: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    let modulus: u64 = 0xFFFF_FFFF;

    for chunk in data.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        sum1 = (sum1 + word) % modulus;
        sum2 = (sum2 + sum1) % modulus;
    }

    let ck_low = modulus - ((sum1 + sum2) % modulus);
    let ck_high = modulus - ((sum1 + ck_low) % modulus);
    (ck_high << 32) | ck_low
}

pub(crate) fn read_u16(b: &[u8], off: usize) -> Result<u16, ApfsError> {
    let s = b.get(off..off + 2).ok_or(ApfsError::CorruptBTree)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32(b: &[u8], off: usize) -> Result<u32, ApfsError> {
    let s = b.get(off..off + 4).ok_or(ApfsError::CorruptBTree)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64(b: &[u8], off: usize) -> Result<u64, ApfsError> {
    let s = b.get(off..off + 8).ok_or(ApfsError::CorruptBTree)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub(crate) fn write_obj_header_and_sign(block: &mut [u8; APFS_BLOCK_SIZE], oid: u64, xid: u64, o_type: u32) {
    block[8..16].copy_from_slice(&oid.to_le_bytes());
    block[16..24].copy_from_slice(&xid.to_le_bytes());
    block[24..28].copy_from_slice(&o_type.to_le_bytes());
    block[28..32].copy_from_slice(&0u32.to_le_bytes());
    let cksum = fletcher64_apfs(&block[8..]);
    block[0..8].copy_from_slice(&cksum.to_le_bytes());
}

pub(crate) fn push_kv_record(
    blk: &mut [u8; APFS_BLOCK_SIZE],
    cur: &mut usize,
    nk: &mut u32,
    k: &[u8],
    v: &[u8],
) -> Result<(), ApfsError> {
    if *cur + 4 + k.len() + v.len() > APFS_BLOCK_SIZE {
        return Err(ApfsError::NoSpace);
    }
    blk[*cur..*cur + 2].copy_from_slice(&(k.len() as u16).to_le_bytes());
    blk[*cur + 2..*cur + 4].copy_from_slice(&(v.len() as u16).to_le_bytes());
    *cur += 4;
    blk[*cur..*cur + k.len()].copy_from_slice(k);
    *cur += k.len();
    blk[*cur..*cur + v.len()].copy_from_slice(v);
    *cur += v.len();
    *nk += 1;
    Ok(())
}

/// Packs `(key, val)` records into 1 or more 4 KiB `BTNODE_LEAF` blocks (returns `(first_key_8B, raw_leaf_block)`).
/// Always produces at least 1 leaf block even if `records` is empty.
pub(crate) fn pack_records_into_leaves(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<([u8; 8], [u8; APFS_BLOCK_SIZE])> {
    if records.is_empty() {
        let mut blk = [0u8; APFS_BLOCK_SIZE];
        blk[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
        blk[34..36].copy_from_slice(&0u16.to_le_bytes());
        blk[36..40].copy_from_slice(&0u32.to_le_bytes());
        return vec![([0u8; 8], blk)];
    }

    let mut out: Vec<([u8; 8], [u8; APFS_BLOCK_SIZE])> = Vec::new();
    let mut cur_blk = [0u8; APFS_BLOCK_SIZE];
    let mut cur_off = 56usize;
    let mut cur_nk = 0u32;
    let mut first_k = [0u8; 8];

    for (k, v) in records {
        let rec_sz = 4 + k.len() + v.len();
        if cur_nk > 0 && cur_off + rec_sz > APFS_BLOCK_SIZE {
            cur_blk[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
            cur_blk[34..36].copy_from_slice(&0u16.to_le_bytes());
            cur_blk[36..40].copy_from_slice(&cur_nk.to_le_bytes());
            out.push((first_k, cur_blk));
            cur_blk = [0u8; APFS_BLOCK_SIZE];
            cur_off = 56;
            cur_nk = 0;
        }
        if cur_nk == 0 {
            first_k = [0u8; 8];
            let take = k.len().min(8);
            first_k[..take].copy_from_slice(&k[..take]);
        }
        push_kv_record(&mut cur_blk, &mut cur_off, &mut cur_nk, k, v)
            .expect("single APFS B-Tree KV record must fit in 4 KiB leaf");
    }

    if cur_nk > 0 {
        cur_blk[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
        cur_blk[34..36].copy_from_slice(&0u16.to_le_bytes());
        cur_blk[36..40].copy_from_slice(&cur_nk.to_le_bytes());
        out.push((first_k, cur_blk));
    }
    out
}

pub(crate) fn count_leaves_for_record_sizes(sizes: &[usize]) -> usize {
    if sizes.is_empty() {
        return 1;
    }
    let mut leaves = 1usize;
    let mut cur_off = 56usize;
    let mut cur_nk = 0u32;
    for &rec_sz in sizes {
        if cur_nk > 0 && cur_off + rec_sz > APFS_BLOCK_SIZE {
            leaves += 1;
            cur_off = 56;
            cur_nk = 0;
        }
        cur_off += rec_sz;
        cur_nk += 1;
    }
    leaves
}

pub(crate) fn collect_catalog_recursive(
    dir_oid: u64,
    prefix: &str,
    inodes: &BTreeMap<u64, ApfsInode>,
    dir_entries: &BTreeMap<(u64, String), u64>,
    symlinks: &BTreeMap<u64, String>,
    out: &mut Vec<ApfsCatalogEntry>,
) -> Result<(), ApfsError> {
    for ((parent, name), &child_oid) in dir_entries {
        if *parent != dir_oid {
            continue;
        }
        let full_path = alloc::format!("{}/{}", prefix, name);
        let inode = inodes.get(&child_oid).ok_or(ApfsError::NotFound)?;
        match inode.mode & S_IFMT {
            S_IFDIR => {
                out.push(ApfsCatalogEntry::Directory {
                    path: full_path.clone(),
                    oid: child_oid,
                });
                collect_catalog_recursive(
                    child_oid,
                    &full_path,
                    inodes,
                    dir_entries,
                    symlinks,
                    out,
                )?;
            }
            S_IFLNK => {
                let target = symlinks
                    .get(&child_oid)
                    .cloned()
                    .ok_or(ApfsError::CorruptBTree)?;
                out.push(ApfsCatalogEntry::Symlink {
                    path: full_path,
                    oid: child_oid,
                    target,
                });
            }
            S_IFREG => {
                out.push(ApfsCatalogEntry::RegularFile {
                    path: full_path,
                    oid: child_oid,
                    mode: inode.mode,
                    size_bytes: inode.size_bytes,
                });
            }
            _ => {}
        }
    }
    Ok(())
}
