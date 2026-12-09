#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-apfs` — 100% `#![forbid(unsafe_code)]` Apple File System (APFS) multi-level B-Tree,
//! symbolic link (`S_IFLNK` / `APFS_TYPE_SYMLINK_TARGET`), dynamic multi-leaf B-Tree splitter,
//! Space Manager block recycler, and Copy-on-Write (`CoW`) transactional volume driver:
//! - `obj_phys_t` (32-byte header with live **Fletcher-64** checksum over `[8..4096]`)
//! - `nx_superblock_t` (`NX_MAGIC = 0x4253_584E` `"NXSB"`, block 0)
//! - `omap_phys_t` + internal/leaf B-Tree (`(oid, xid) -> paddr` object map resolution)
//! - `apfs_superblock_t` (`APFS_MAGIC = 0x4253_5041` `"APSB"`, volume name at `+0x2C0`)
//! - Multi-level FS Root B-Tree (`BTNODE_ROOT` internal index nodes -> dynamic `N` `BTNODE_LEAF` leaf nodes)
//! - Native symbolic links (`S_IFLNK = 0o120000`, `APFS_TYPE_SYMLINK_TARGET = 10`) & zero-data-read catalog export
//! - Space Manager reclaimed-block recycler (`reclaimed_pool`) & `commit_unlink_file_cow`
//! - Crash-consistent Copy-on-Write (`CoW`, `xid -> xid + 1`) file create/overwrite/unlink flushed to `BlockDevice`!

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_storage::BlockDevice;

pub const APFS_BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_APFS_BLOCK: u64 = 8; // 4096 / 512
pub const NX_MAGIC: u32 = 0x4253_584E;      // 'BSXN' LE ("NXSB")
pub const APFS_MAGIC: u32 = 0x4253_5041;    // 'BSPA' LE ("APSB")

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x8000_0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x8000_0002;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x0000_0003;
pub const OBJECT_TYPE_OMAP: u32 = 0x8000_000B;
pub const OBJECT_TYPE_FS: u32 = 0x0000_000D;

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;

pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;
pub const APFS_TYPE_SYMLINK_TARGET: u8 = 10;

pub const APFS_ROOT_DIR_OID: u64 = 2;
pub const S_IFMT: u16 = 0o170000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApfsError {
    InvalidImageSize,
    IoError,
    NoSpace,
    ChecksumMismatch { block: u64 },
    BadContainerMagic,
    BadVolumeMagic,
    ObjectNotFound { oid: u64 },
    CorruptBTree,
    NotFound,
    NotADirectory,
    NotARegularFile,
    NotASymlink,
}

/// Metadata-only catalog entry exported by `ApfsStreamingVolume::export_catalog_entries()`
/// without reading any file extent blocks into RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApfsCatalogEntry {
    Directory {
        path: String,
        oid: u64,
    },
    Symlink {
        path: String,
        oid: u64,
        target: String,
    },
    RegularFile {
        path: String,
        oid: u64,
        mode: u16,
        size_bytes: u64,
    },
}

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

fn read_u16(b: &[u8], off: usize) -> Result<u16, ApfsError> {
    let s = b.get(off..off + 2).ok_or(ApfsError::CorruptBTree)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, ApfsError> {
    let s = b.get(off..off + 4).ok_or(ApfsError::CorruptBTree)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, ApfsError> {
    let s = b.get(off..off + 8).ok_or(ApfsError::CorruptBTree)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn write_obj_header_and_sign(block: &mut [u8; APFS_BLOCK_SIZE], oid: u64, xid: u64, o_type: u32) {
    block[8..16].copy_from_slice(&oid.to_le_bytes());
    block[16..24].copy_from_slice(&xid.to_le_bytes());
    block[24..28].copy_from_slice(&o_type.to_le_bytes());
    block[28..32].copy_from_slice(&0u32.to_le_bytes());
    let cksum = fletcher64_apfs(&block[8..]);
    block[0..8].copy_from_slice(&cksum.to_le_bytes());
}

fn push_kv_record(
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
fn pack_records_into_leaves(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<([u8; 8], [u8; APFS_BLOCK_SIZE])> {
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

fn count_leaves_for_record_sizes(sizes: &[usize]) -> usize {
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

fn collect_catalog_recursive(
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

#[derive(Debug, Clone)]
pub struct ApfsInode {
    pub oid: u64,
    pub parent_id: u64,
    pub mode: u16,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct FileExtent {
    logical_off: u64,
    length_bytes: u64,
    phys_block: u64,
}

/// Mounted APFS Volume supporting multi-level B-Tree reads, symbolic links, Space Manager block recycling,
/// AND Copy-on-Write (`CoW`) write/unlink transactions!
pub struct ApfsVolume {
    blocks: Vec<u8>,
    block_count: u64,
    used_blocks: u64,
    btree_height: u16,
    next_oid: u64,
    volume_name: String,
    xid: u64,
    inodes: BTreeMap<u64, ApfsInode>,
    dir_entries: BTreeMap<(u64, String), u64>,
    extents: BTreeMap<u64, Vec<FileExtent>>,
    symlinks: BTreeMap<u64, String>,
    reclaimed_pool: Vec<u64>,
    reclaimed_blocks_total: u64,
    reused_blocks_total: u64,
}

impl ApfsVolume {
    fn get_verified_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        if paddr >= self.block_count {
            return Err(ApfsError::InvalidImageSize);
        }
        let start = (paddr as usize) * APFS_BLOCK_SIZE;
        let blk = &self.blocks[start..start + APFS_BLOCK_SIZE];
        let stored = read_u64(blk, 0)?;
        let calc = fletcher64_apfs(&blk[8..]);
        if stored != calc {
            return Err(ApfsError::ChecksumMismatch { block: paddr });
        }
        Ok(blk)
    }

    fn get_raw_data_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        if paddr >= self.block_count {
            return Err(ApfsError::InvalidImageSize);
        }
        let start = (paddr as usize) * APFS_BLOCK_SIZE;
        Ok(&self.blocks[start..start + APFS_BLOCK_SIZE])
    }

    /// Mounts an APFS container directly off any `BlockDevice` (`q35_ahci.rkext` SATA DMA or `drv-nvme` PCIe NVMe)!
    pub fn mount_from_block_device(dev: &dyn BlockDevice) -> Result<Self, ApfsError> {
        let total_secs = dev.total_sectors();
        if total_secs < SECTORS_PER_APFS_BLOCK {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut blk0 = [0u8; APFS_BLOCK_SIZE];
        dev.read_sectors(0, &mut blk0).map_err(|_| ApfsError::IoError)?;
        if read_u64(&blk0, 0)? != fletcher64_apfs(&blk0[8..]) {
            return Err(ApfsError::ChecksumMismatch { block: 0 });
        }
        if read_u32(&blk0, 32)? != NX_MAGIC {
            return Err(ApfsError::BadContainerMagic);
        }
        let nx_block_count = read_u64(&blk0, 40)?;
        let max_dev_blocks = total_secs / SECTORS_PER_APFS_BLOCK;
        let cap_blocks = max_dev_blocks.max(nx_block_count);

        let read_blocks = nx_block_count.min(max_dev_blocks) as usize;
        let mut image = vec![0u8; (cap_blocks as usize) * APFS_BLOCK_SIZE];
        image[..APFS_BLOCK_SIZE].copy_from_slice(&blk0);
        for b in 1..read_blocks {
            let off = b * APFS_BLOCK_SIZE;
            dev.read_sectors(
                (b as u64) * SECTORS_PER_APFS_BLOCK,
                &mut image[off..off + APFS_BLOCK_SIZE],
            )
            .map_err(|_| ApfsError::IoError)?;
        }

        let mut mounted = Self::mount_container_volume0(image)?;
        mounted.used_blocks = nx_block_count;
        Ok(mounted)
    }

    /// Mounts Volume `0` from a 4KiB-block APFS container image, verifying Fletcher-64 checksums
    /// across `NXSB`, container `omap`, `APSB`, volume `omap`, and single- or multi-level FS Root B-Trees!
    pub fn mount_container_volume0(image: Vec<u8>) -> Result<Self, ApfsError> {
        if image.len() < APFS_BLOCK_SIZE || (image.len() % APFS_BLOCK_SIZE) != 0 {
            return Err(ApfsError::InvalidImageSize);
        }
        let block_count = (image.len() / APFS_BLOCK_SIZE) as u64;
        let mut vol = Self {
            blocks: image,
            block_count,
            used_blocks: block_count,
            btree_height: 1,
            next_oid: 64,
            volume_name: String::new(),
            xid: 0,
            inodes: BTreeMap::new(),
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            reclaimed_pool: Vec::new(),
            reclaimed_blocks_total: 0,
            reused_blocks_total: 0,
        };

        let nxsb = vol.get_verified_block(0)?;
        if read_u32(nxsb, 32)? != NX_MAGIC || read_u32(nxsb, 36)? != (APFS_BLOCK_SIZE as u32) {
            return Err(ApfsError::BadContainerMagic);
        }
        let xid = read_u64(nxsb, 16)?;
        let nx_used = read_u64(nxsb, 40)?.min(block_count).max(7);
        let nx_omap_paddr = read_u64(nxsb, 160)?;
        let fs0_virt_oid = read_u64(nxsb, 184)?;

        let apsb_paddr = vol.lookup_omap(nx_omap_paddr, fs0_virt_oid)?;

        let apsb = vol.get_verified_block(apsb_paddr)?;
        if read_u32(apsb, 32)? != APFS_MAGIC {
            return Err(ApfsError::BadVolumeMagic);
        }
        let vol_omap_paddr = read_u64(apsb, 128)?;
        let root_tree_virt_oid = read_u64(apsb, 136)?;
        let raw_name = &apsb[704..960];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
        let vol_name =
            String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFSVolume"));

        let root_tree_paddr = vol.lookup_omap(vol_omap_paddr, root_tree_virt_oid)?;
        vol.volume_name = vol_name;
        vol.xid = xid;
        vol.used_blocks = nx_used;
        vol.parse_fs_btree_node_recursive(root_tree_paddr, 0)?;

        if let Some(&max_oid) = vol.inodes.keys().next_back() {
            vol.next_oid = (max_oid + 1).max(64);
        }

        Ok(vol)
    }

    fn lookup_omap(&self, omap_paddr: u64, target_oid: u64) -> Result<u64, ApfsError> {
        let omap_blk = self.get_verified_block(omap_paddr)?;
        let tree_paddr = read_u64(omap_blk, 48)?;
        let btree_blk = self.get_verified_block(tree_paddr)?;
        let btn_flags = read_u16(btree_blk, 32)?;
        if (btn_flags & BTNODE_LEAF) == 0 {
            return Err(ApfsError::CorruptBTree);
        }
        let nkeys = read_u32(btree_blk, 36)? as usize;
        let mut off = 56usize;
        let mut best: Option<(u64, u64)> = None;
        for _ in 0..nkeys {
            if off + 32 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let oid = read_u64(btree_blk, off)?;
            let xid = read_u64(btree_blk, off + 8)?;
            let paddr = read_u64(btree_blk, off + 24)?;
            if oid == target_oid {
                match best {
                    None => best = Some((xid, paddr)),
                    Some((best_xid, _)) if xid >= best_xid => best = Some((xid, paddr)),
                    _ => {}
                }
            }
            off += 32;
        }
        best.map(|(_, pa)| pa)
            .ok_or(ApfsError::ObjectNotFound { oid: target_oid })
    }

    /// Recursively walks internal index nodes (`btn_level >= 1`) and leaf nodes (`BTNODE_LEAF`)!
    fn parse_fs_btree_node_recursive(&mut self, node_paddr: u64, depth: u16) -> Result<(), ApfsError> {
        if depth > 8 {
            return Err(ApfsError::CorruptBTree);
        }
        let blk = self.get_verified_block(node_paddr)?.to_vec();
        let flags = read_u16(&blk, 32)?;
        let level = read_u16(&blk, 34)?;
        let nkeys = read_u32(&blk, 36)? as usize;

        if depth == 0 {
            self.btree_height = level + 1;
        }

        if (flags & BTNODE_LEAF) == 0 {
            let mut pos = 56usize;
            for _ in 0..nkeys {
                if pos + 12 > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let key_len = read_u16(&blk, pos)? as usize;
                let val_len = read_u16(&blk, pos + 2)? as usize;
                pos += 4;
                if key_len < 8 || val_len < 8 || pos + key_len + val_len > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let child_paddr = read_u64(&blk, pos + key_len)?;
                pos += key_len + val_len;
                self.parse_fs_btree_node_recursive(child_paddr, depth + 1)?;
            }
            return Ok(());
        }

        let mut pos = 56usize;
        for _ in 0..nkeys {
            if pos + 8 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key_len = read_u16(&blk, pos)? as usize;
            let val_len = read_u16(&blk, pos + 2)? as usize;
            pos += 4;
            if key_len < 8 || pos + key_len + val_len > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &blk[pos..pos + key_len];
            let val = &blk[pos + key_len..pos + key_len + val_len];
            pos += key_len + val_len;

            let obj_id_and_type = read_u64(key, 0)?;
            let oid = obj_id_and_type & 0x0FFF_FFFF_FFFF_FFFF;
            let rec_type = (obj_id_and_type >> 60) as u8;

            match rec_type {
                APFS_TYPE_INODE => {
                    if val.len() < 26 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let parent_id = read_u64(val, 0)?;
                    let mode = read_u16(val, 16)?;
                    let size_bytes = read_u64(val, 18)?;
                    self.inodes.insert(
                        oid,
                        ApfsInode {
                            oid,
                            parent_id,
                            mode,
                            size_bytes,
                        },
                    );
                }
                APFS_TYPE_DIR_REC => {
                    if key.len() < 10 || val.len() < 8 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let name_raw = &key[8..];
                    let end = name_raw
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_raw.len());
                    let name = String::from(
                        core::str::from_utf8(&name_raw[..end])
                            .map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    let child_oid = read_u64(val, 0)?;
                    self.dir_entries.insert((oid, name), child_oid);
                }
                APFS_TYPE_FILE_EXTENT => {
                    if key.len() < 16 || val.len() < 16 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let logical_off = read_u64(key, 8)?;
                    let length_bytes = read_u64(val, 0)?;
                    let phys_block = read_u64(val, 8)?;
                    self.extents.entry(oid).or_default().push(FileExtent {
                        logical_off,
                        length_bytes,
                        phys_block,
                    });
                }
                APFS_TYPE_SYMLINK_TARGET => {
                    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    let target = String::from(
                        core::str::from_utf8(&val[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.symlinks.insert(oid, target);
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    #[inline]
    pub const fn transaction_xid(&self) -> u64 {
        self.xid
    }

    #[inline]
    pub const fn btree_height(&self) -> u16 {
        self.btree_height
    }

    #[inline]
    pub fn space_manager_stats(&self) -> (usize, u64, u64) {
        (
            self.reclaimed_pool.len(),
            self.reclaimed_blocks_total,
            self.reused_blocks_total,
        )
    }

    pub fn stat_path(&self, path: &str) -> Result<&ApfsInode, ApfsError> {
        let mut cur_oid = APFS_ROOT_DIR_OID;
        for comp in path.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            let dir_inode = self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)?;
            if (dir_inode.mode & S_IFMT) != S_IFDIR {
                return Err(ApfsError::NotADirectory);
            }
            cur_oid = *self
                .dir_entries
                .get(&(cur_oid, String::from(comp)))
                .ok_or(ApfsError::NotFound)?;
        }
        self.inodes.get(&cur_oid).ok_or(ApfsError::NotFound)
    }

    pub fn read_symlink(&self, path: &str) -> Result<String, ApfsError> {
        let inode = self.stat_path(path)?;
        if (inode.mode & S_IFMT) != S_IFLNK {
            return Err(ApfsError::NotASymlink);
        }
        self.symlinks
            .get(&inode.oid)
            .cloned()
            .ok_or(ApfsError::NotFound)
    }

    pub fn export_catalog_entries(&self) -> Result<Vec<ApfsCatalogEntry>, ApfsError> {
        let mut out = Vec::new();
        collect_catalog_recursive(
            APFS_ROOT_DIR_OID,
            "",
            &self.inodes,
            &self.dir_entries,
            &self.symlinks,
            &mut out,
        )?;
        Ok(out)
    }

    pub fn list_directory(&self, path: &str) -> Result<Vec<(String, u64, u16)>, ApfsError> {
        let dir_ino = self.stat_path(path)?;
        if (dir_ino.mode & S_IFMT) != S_IFDIR {
            return Err(ApfsError::NotADirectory);
        }
        let dir_oid = dir_ino.oid;
        let mut entries = Vec::new();
        for ((parent_oid, name), &child_oid) in &self.dir_entries {
            if *parent_oid == dir_oid {
                if let Some(c_ino) = self.inodes.get(&child_oid) {
                    entries.push((name.clone(), child_oid, c_ino.mode));
                }
            }
        }
        Ok(entries)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let inode = self.stat_path(path)?;
        if (inode.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }
        let total_size = inode.size_bytes as usize;
        if total_size == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; total_size];
        if let Some(ext_list) = self.extents.get(&inode.oid) {
            for ext in ext_list {
                let blocks =
                    ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                for b_idx in 0..blocks {
                    let dst_off = (ext.logical_off as usize) + b_idx * APFS_BLOCK_SIZE;
                    if dst_off >= total_size {
                        break;
                    }
                    let blk = self.get_raw_data_block(ext.phys_block + (b_idx as u64))?;
                    let copy_len = (total_size - dst_off).min(APFS_BLOCK_SIZE);
                    out[dst_off..dst_off + copy_len].copy_from_slice(&blk[..copy_len]);
                }
            }
        }
        Ok(out)
    }

    fn alloc_cow_block(&mut self, cursor: &mut u64) -> Result<u64, ApfsError> {
        if let Some(reused_pa) = self.reclaimed_pool.pop() {
            self.reused_blocks_total += 1;
            return Ok(reused_pa);
        }
        if *cursor >= self.block_count {
            return Err(ApfsError::NoSpace);
        }
        let pa = *cursor;
        *cursor += 1;
        Ok(pa)
    }

    fn collect_extent_blocks(ext_list: &[FileExtent]) -> Vec<u64> {
        let mut out = Vec::new();
        for ext in ext_list {
            let blks = ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
            for i in 0..blks {
                out.push(ext.phys_block + (i as u64));
            }
        }
        out
    }

    fn commit_metadata_tree_cow(
        &mut self,
        new_xid: u64,
        alloc_cursor: &mut u64,
        mut dirty_blocks: Vec<(u64, [u8; APFS_BLOCK_SIZE])>,
        pending_reclaim: Vec<u64>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let mut inode_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(self.inodes.len());
        for ino in self.inodes.values() {
            let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
            let mut v = [0u8; 26];
            v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
            v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
            v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
            v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
            inode_recs.push((hdr.to_le_bytes().to_vec(), v.to_vec()));
        }

        let mut other_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for ((parent_oid, name), &child_oid) in &self.dir_entries {
            let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
            let mut k = Vec::with_capacity(9 + name.len());
            k.extend_from_slice(&hdr.to_le_bytes());
            k.extend_from_slice(name.as_bytes());
            k.push(0);
            other_recs.push((k, child_oid.to_le_bytes().to_vec()));
        }
        for (&s_oid, target) in &self.symlinks {
            let hdr = s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
            let mut v = Vec::with_capacity(target.len() + 1);
            v.extend_from_slice(target.as_bytes());
            v.push(0);
            other_recs.push((hdr.to_le_bytes().to_vec(), v));
        }
        for (&f_oid, ext_list) in &self.extents {
            for ext in ext_list {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                other_recs.push((k.to_vec(), v.to_vec()));
            }
        }

        let inode_leaves = pack_records_into_leaves(&inode_recs);
        let other_leaves = pack_records_into_leaves(&other_recs);

        let mut root_idx = [0u8; APFS_BLOCK_SIZE];
        let mut cur_r = 56usize;
        let mut nk_r = 0u32;

        for (first_k, mut leaf_blk) in inode_leaves {
            let leaf_pa = self.alloc_cow_block(alloc_cursor)?;
            write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
            dirty_blocks.push((leaf_pa, leaf_blk));
        }
        if !other_recs.is_empty() {
            for (first_k, mut leaf_blk) in other_leaves {
                let leaf_pa = self.alloc_cow_block(alloc_cursor)?;
                write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
                push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
                dirty_blocks.push((leaf_pa, leaf_blk));
            }
        } else {
            let unused_leaf_pa = self.alloc_cow_block(alloc_cursor)?;
            let mut empty_leaf = [0u8; APFS_BLOCK_SIZE];
            empty_leaf[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
            write_obj_header_and_sign(&mut empty_leaf, unused_leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            dirty_blocks.push((unused_leaf_pa, empty_leaf));
        }

        let root_idx_pa = self.alloc_cow_block(alloc_cursor)?;
        root_idx[32..34].copy_from_slice(&BTNODE_ROOT.to_le_bytes());
        root_idx[34..36].copy_from_slice(&1u16.to_le_bytes());
        root_idx[36..40].copy_from_slice(&nk_r.to_le_bytes());
        write_obj_header_and_sign(&mut root_idx, 0x402, new_xid, OBJECT_TYPE_BTREE);
        dirty_blocks.push((root_idx_pa, root_idx));

        // CoW Volume `omap` (`0x402 -> root_idx_pa`) & `APSB`
        let vol_omap_pa = self.alloc_cow_block(alloc_cursor)?;
        let vol_omap_tree_pa = self.alloc_cow_block(alloc_cursor)?;
        let apsb_pa = self.alloc_cow_block(alloc_cursor)?;

        let mut vol_omap = [0u8; APFS_BLOCK_SIZE];
        vol_omap[48..56].copy_from_slice(&vol_omap_tree_pa.to_le_bytes());
        write_obj_header_and_sign(&mut vol_omap, vol_omap_pa, new_xid, OBJECT_TYPE_OMAP);

        let mut vol_omap_tree = [0u8; APFS_BLOCK_SIZE];
        vol_omap_tree[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        vol_omap_tree[36..40].copy_from_slice(&1u32.to_le_bytes());
        vol_omap_tree[56..64].copy_from_slice(&0x402u64.to_le_bytes());
        vol_omap_tree[64..72].copy_from_slice(&new_xid.to_le_bytes());
        vol_omap_tree[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        vol_omap_tree[80..88].copy_from_slice(&root_idx_pa.to_le_bytes());
        write_obj_header_and_sign(&mut vol_omap_tree, vol_omap_tree_pa, new_xid, OBJECT_TYPE_BTREE);

        let mut apsb = [0u8; APFS_BLOCK_SIZE];
        apsb[32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
        apsb[128..136].copy_from_slice(&vol_omap_pa.to_le_bytes());
        apsb[136..144].copy_from_slice(&0x402u64.to_le_bytes());
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        apsb[704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut apsb, 0x400, new_xid, OBJECT_TYPE_FS);

        dirty_blocks.push((vol_omap_pa, vol_omap));
        dirty_blocks.push((vol_omap_tree_pa, vol_omap_tree));
        dirty_blocks.push((apsb_pa, apsb));

        // CoW Container `omap` (`0x400 -> apsb_pa`) & atomic `NXSB` (block `0`)
        let nx_omap_pa = self.alloc_cow_block(alloc_cursor)?;
        let nx_omap_tree_pa = self.alloc_cow_block(alloc_cursor)?;

        let mut nx_omap = [0u8; APFS_BLOCK_SIZE];
        nx_omap[48..56].copy_from_slice(&nx_omap_tree_pa.to_le_bytes());
        write_obj_header_and_sign(&mut nx_omap, nx_omap_pa, new_xid, OBJECT_TYPE_OMAP);

        let mut nx_omap_tree = [0u8; APFS_BLOCK_SIZE];
        nx_omap_tree[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        nx_omap_tree[36..40].copy_from_slice(&1u32.to_le_bytes());
        nx_omap_tree[56..64].copy_from_slice(&0x400u64.to_le_bytes());
        nx_omap_tree[64..72].copy_from_slice(&new_xid.to_le_bytes());
        nx_omap_tree[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        nx_omap_tree[80..88].copy_from_slice(&apsb_pa.to_le_bytes());
        write_obj_header_and_sign(&mut nx_omap_tree, nx_omap_tree_pa, new_xid, OBJECT_TYPE_BTREE);

        dirty_blocks.push((nx_omap_pa, nx_omap));
        dirty_blocks.push((nx_omap_tree_pa, nx_omap_tree));

        let high_water = (*alloc_cursor).max(self.used_blocks);
        let mut nxsb = [0u8; APFS_BLOCK_SIZE];
        nxsb[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        nxsb[36..40].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        nxsb[40..48].copy_from_slice(&high_water.to_le_bytes());
        nxsb[160..168].copy_from_slice(&nx_omap_pa.to_le_bytes());
        nxsb[184..192].copy_from_slice(&0x400u64.to_le_bytes());
        write_obj_header_and_sign(&mut nxsb, 1, new_xid, OBJECT_TYPE_NX_SUPERBLOCK);

        // Flush CoW blocks to `BlockDevice` FIRST, then atomically write Block 0 (`NXSB`) + `flush()`!
        for &(pa, ref blk) in &dirty_blocks {
            let off = (pa as usize) * APFS_BLOCK_SIZE;
            self.blocks[off..off + APFS_BLOCK_SIZE].copy_from_slice(blk);
            if let Some(dev) = target_dev {
                dev.write_sectors(pa * SECTORS_PER_APFS_BLOCK, blk)
                    .map_err(|_| ApfsError::IoError)?;
            }
        }
        if let Some(dev) = target_dev {
            dev.flush().map_err(|_| ApfsError::IoError)?;
            dev.write_sectors(0, &nxsb).map_err(|_| ApfsError::IoError)?;
            dev.flush().map_err(|_| ApfsError::IoError)?;
        }
        self.blocks[0..APFS_BLOCK_SIZE].copy_from_slice(&nxsb);
        self.xid = new_xid;
        self.used_blocks = high_water;
        self.btree_height = 2;

        // Only AFTER `NXSB` is committed do we release old CoW extent blocks into Space Manager!
        if !pending_reclaim.is_empty() {
            self.reclaimed_blocks_total += pending_reclaim.len() as u64;
            self.reclaimed_pool.extend(pending_reclaim);
        }

        Ok(new_xid)
    }

    /// Commits a crash-consistent Copy-on-Write (`CoW`, `xid -> xid + 1`) file create/overwrite transaction!
    /// Reuses blocks from Space Manager `reclaimed_pool` when available, and recycles overwritten extents AFTER `NXSB` commit!
    pub fn commit_write_file_cow(
        &mut self,
        path: &str,
        data: Vec<u8>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(ApfsError::NotARegularFile);
        }

        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in &comps[..comps.len() - 1] {
            let key = (cur_dir, String::from(dname));
            if let Some(&existing) = self.dir_entries.get(&key) {
                cur_dir = existing;
            } else {
                let d_oid = self.next_oid;
                self.next_oid += 1;
                self.dir_entries.insert(key, d_oid);
                self.inodes.insert(
                    d_oid,
                    ApfsInode {
                        oid: d_oid,
                        parent_id: cur_dir,
                        mode: S_IFDIR | 0o755,
                        size_bytes: 0,
                    },
                );
                cur_dir = d_oid;
            }
        }

        let fname = String::from(comps[comps.len() - 1]);
        let file_oid = if let Some(&oid) = self.dir_entries.get(&(cur_dir, fname.clone())) {
            oid
        } else {
            let oid = self.next_oid;
            self.next_oid += 1;
            self.dir_entries.insert((cur_dir, fname), oid);
            oid
        };

        let data_blks = if data.is_empty() {
            0usize
        } else {
            (data.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE
        };

        let total_needed = (data_blks as u64) + 8;
        let avail_from_pool = self.reclaimed_pool.len() as u64;
        let fresh_needed = total_needed.saturating_sub(avail_from_pool);
        if self.used_blocks + fresh_needed > self.block_count {
            return Err(ApfsError::NoSpace);
        }

        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        let mut dirty_blocks: Vec<(u64, [u8; APFS_BLOCK_SIZE])> = Vec::new();

        self.symlinks.remove(&file_oid);
        let pending_reclaim = self
            .extents
            .remove(&file_oid)
            .map(|old| Self::collect_extent_blocks(&old))
            .unwrap_or_default();

        if data_blks > 0 {
            let mut new_exts = Vec::new();
            for i in 0..data_blks {
                let blk_pa = self.alloc_cow_block(&mut alloc_cursor)?;
                let mut dblk = [0u8; APFS_BLOCK_SIZE];
                let s = i * APFS_BLOCK_SIZE;
                let e = (s + APFS_BLOCK_SIZE).min(data.len());
                dblk[..e - s].copy_from_slice(&data[s..e]);
                dirty_blocks.push((blk_pa, dblk));
                new_exts.push(FileExtent {
                    logical_off: (i * APFS_BLOCK_SIZE) as u64,
                    length_bytes: APFS_BLOCK_SIZE as u64,
                    phys_block: blk_pa,
                });
            }
            self.extents.insert(file_oid, new_exts);
        }

        self.inodes.insert(
            file_oid,
            ApfsInode {
                oid: file_oid,
                parent_id: cur_dir,
                mode: S_IFREG | 0o644,
                size_bytes: data.len() as u64,
            },
        );

        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            dirty_blocks,
            pending_reclaim,
            target_dev,
        )
    }

    /// Commits a Copy-on-Write file deletion (`unlink`) transaction and recycles the file's
    /// physical data extent blocks into the Space Manager `reclaimed_pool`!
    pub fn commit_unlink_file_cow(
        &mut self,
        path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(ApfsError::NotFound);
        }

        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dname in &comps[..comps.len() - 1] {
            cur_dir = *self
                .dir_entries
                .get(&(cur_dir, String::from(dname)))
                .ok_or(ApfsError::NotFound)?;
        }
        let fname = String::from(comps[comps.len() - 1]);
        let file_oid = *self
            .dir_entries
            .get(&(cur_dir, fname.clone()))
            .ok_or(ApfsError::NotFound)?;

        let ino = self.inodes.get(&file_oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }

        let fresh_needed = 8u64.saturating_sub(self.reclaimed_pool.len() as u64);
        if self.used_blocks + fresh_needed > self.block_count {
            return Err(ApfsError::NoSpace);
        }

        self.dir_entries.remove(&(cur_dir, fname));
        self.inodes.remove(&file_oid);
        let pending_reclaim = self
            .extents
            .remove(&file_oid)
            .map(|old| Self::collect_extent_blocks(&old))
            .unwrap_or_default();

        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn export_all_files(&self) -> Result<Vec<(String, Vec<u8>)>, ApfsError> {
        let mut results = Vec::new();
        self.walk_export(APFS_ROOT_DIR_OID, "", &mut results)?;
        Ok(results)
    }

    fn walk_export(
        &self,
        dir_oid: u64,
        prefix: &str,
        out: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<(), ApfsError> {
        for ((parent, name), &child_oid) in &self.dir_entries {
            if *parent != dir_oid {
                continue;
            }
            let full_path = alloc::format!("{}/{}", prefix, name);
            let inode = self.inodes.get(&child_oid).ok_or(ApfsError::NotFound)?;
            if (inode.mode & S_IFMT) == S_IFDIR {
                self.walk_export(child_oid, &full_path, out)?;
            } else if (inode.mode & S_IFMT) == S_IFREG {
                let data = self.read_file(&full_path)?;
                out.push((full_path, data));
            }
        }
        Ok(())
    }
}

pub const STREAMING_LRU_CAPACITY_BLOCKS: usize = 128; // Bounded 512 KiB LRU cache for arbitrarily large SATA/NVMe volumes!

struct LruBlockSlot {
    paddr: u64,
    last_tick: u64,
    data: Box<[u8; APFS_BLOCK_SIZE]>,
}

/// Zero-full-volume-RAM-copy Streaming APFS driver backed by a fixed 128-slot (512 KiB) 4KiB LRU Block Cache!
pub struct ApfsStreamingVolume {
    dev: Arc<dyn BlockDevice>,
    total_blocks: u64,
    volume_name: String,
    xid: u64,
    inodes: BTreeMap<u64, ApfsInode>,
    dir_entries: BTreeMap<(u64, String), u64>,
    extents: BTreeMap<u64, Vec<FileExtent>>,
    symlinks: BTreeMap<u64, String>,
    lru: Vec<LruBlockSlot>,
    clock: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
}

impl ApfsStreamingVolume {
    pub fn open_streaming(dev: Arc<dyn BlockDevice>) -> Result<Self, ApfsError> {
        let total_secs = dev.total_sectors();
        if total_secs < SECTORS_PER_APFS_BLOCK {
            return Err(ApfsError::InvalidImageSize);
        }
        let mut s = Self {
            total_blocks: total_secs / SECTORS_PER_APFS_BLOCK,
            dev,
            volume_name: String::new(),
            xid: 0,
            inodes: BTreeMap::new(),
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            lru: Vec::with_capacity(STREAMING_LRU_CAPACITY_BLOCKS),
            clock: 0,
            cache_hits: 0,
            cache_misses: 0,
            cache_evictions: 0,
        };

        let nxsb = s.read_verified_meta_block(0)?;
        if read_u32(&nxsb, 32)? != NX_MAGIC {
            return Err(ApfsError::BadContainerMagic);
        }
        let xid = read_u64(&nxsb, 16)?;
        let nx_omap_pa = read_u64(&nxsb, 160)?;
        let fs0_oid = read_u64(&nxsb, 184)?;
        let apsb_pa = s.lookup_omap_streaming(nx_omap_pa, fs0_oid)?;
        let apsb = s.read_verified_meta_block(apsb_pa)?;
        if read_u32(&apsb, 32)? != APFS_MAGIC {
            return Err(ApfsError::BadVolumeMagic);
        }
        let vol_omap_pa = read_u64(&apsb, 128)?;
        let root_tree_oid = read_u64(&apsb, 136)?;
        let raw_name = &apsb[704..960];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
        s.volume_name =
            String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFSVolume"));
        s.xid = xid;

        let root_tree_pa = s.lookup_omap_streaming(vol_omap_pa, root_tree_oid)?;
        s.walk_btree_streaming(root_tree_pa, 0)?;
        Ok(s)
    }

    fn read_block_lru_ref(&mut self, paddr: u64) -> Result<&[u8; APFS_BLOCK_SIZE], ApfsError> {
        if paddr >= self.total_blocks {
            return Err(ApfsError::InvalidImageSize);
        }
        self.clock += 1;
        if let Some(idx) = self.lru.iter().position(|e| e.paddr == paddr) {
            self.lru[idx].last_tick = self.clock;
            self.cache_hits += 1;
            return Ok(&self.lru[idx].data);
        }
        self.cache_misses += 1;
        let mut boxed_buf: Box<[u8; APFS_BLOCK_SIZE]> =
            vec![0u8; APFS_BLOCK_SIZE].into_boxed_slice().try_into().unwrap();
        self.dev
            .read_sectors(paddr * SECTORS_PER_APFS_BLOCK, &mut boxed_buf[..])
            .map_err(|_| ApfsError::IoError)?;
        if self.lru.len() >= STREAMING_LRU_CAPACITY_BLOCKS {
            let evict_idx = self
                .lru
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_tick)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.lru[evict_idx] = LruBlockSlot {
                paddr,
                last_tick: self.clock,
                data: boxed_buf,
            };
            self.cache_evictions += 1;
            Ok(&self.lru[evict_idx].data)
        } else {
            self.lru.push(LruBlockSlot {
                paddr,
                last_tick: self.clock,
                data: boxed_buf,
            });
            let last = self.lru.len() - 1;
            Ok(&self.lru[last].data)
        }
    }

    fn read_verified_meta_block(&mut self, paddr: u64) -> Result<Vec<u8>, ApfsError> {
        let blk = self.read_block_lru_ref(paddr)?;
        if read_u64(blk, 0)? != fletcher64_apfs(&blk[8..]) {
            return Err(ApfsError::ChecksumMismatch { block: paddr });
        }
        Ok(blk.to_vec())
    }

    fn lookup_omap_streaming(&mut self, omap_pa: u64, target_oid: u64) -> Result<u64, ApfsError> {
        let omap_blk = self.read_verified_meta_block(omap_pa)?;
        let tree_pa = read_u64(&omap_blk, 48)?;
        let btree_blk = self.read_verified_meta_block(tree_pa)?;
        let nkeys = read_u32(&btree_blk, 36)? as usize;
        let mut off = 56usize;
        let mut best: Option<(u64, u64)> = None;
        for _ in 0..nkeys {
            if off + 32 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let oid = read_u64(&btree_blk, off)?;
            let xid = read_u64(&btree_blk, off + 8)?;
            let pa = read_u64(&btree_blk, off + 24)?;
            if oid == target_oid && best.map_or(true, |(bx, _)| xid >= bx) {
                best = Some((xid, pa));
            }
            off += 32;
        }
        best.map(|(_, pa)| pa)
            .ok_or(ApfsError::ObjectNotFound { oid: target_oid })
    }

    fn walk_btree_streaming(&mut self, node_pa: u64, depth: u16) -> Result<(), ApfsError> {
        if depth > 8 {
            return Err(ApfsError::CorruptBTree);
        }
        let blk = self.read_verified_meta_block(node_pa)?;
        let flags = read_u16(&blk, 32)?;
        let nkeys = read_u32(&blk, 36)? as usize;
        if (flags & BTNODE_LEAF) == 0 {
            let mut pos = 56usize;
            for _ in 0..nkeys {
                let kl = read_u16(&blk, pos)? as usize;
                let vl = read_u16(&blk, pos + 2)? as usize;
                pos += 4;
                if kl < 8 || vl < 8 || pos + kl + vl > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let child_pa = read_u64(&blk, pos + kl)?;
                pos += kl + vl;
                self.walk_btree_streaming(child_pa, depth + 1)?;
            }
            return Ok(());
        }
        let mut pos = 56usize;
        for _ in 0..nkeys {
            let kl = read_u16(&blk, pos)? as usize;
            let vl = read_u16(&blk, pos + 2)? as usize;
            pos += 4;
            if kl < 8 || pos + kl + vl > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &blk[pos..pos + kl];
            let val = &blk[pos + kl..pos + kl + vl];
            pos += kl + vl;
            let hdr = read_u64(key, 0)?;
            let oid = hdr & 0x0FFF_FFFF_FFFF_FFFF;
            let rtype = (hdr >> 60) as u8;
            match rtype {
                APFS_TYPE_INODE if val.len() >= 26 => {
                    self.inodes.insert(
                        oid,
                        ApfsInode {
                            oid,
                            parent_id: read_u64(val, 0)?,
                            mode: read_u16(val, 16)?,
                            size_bytes: read_u64(val, 18)?,
                        },
                    );
                }
                APFS_TYPE_DIR_REC if key.len() >= 10 && val.len() >= 8 => {
                    let raw = &key[8..];
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let name = String::from(
                        core::str::from_utf8(&raw[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.dir_entries.insert((oid, name), read_u64(val, 0)?);
                }
                APFS_TYPE_FILE_EXTENT if key.len() >= 16 && val.len() >= 16 => {
                    self.extents.entry(oid).or_default().push(FileExtent {
                        logical_off: read_u64(key, 8)?,
                        length_bytes: read_u64(val, 0)?,
                        phys_block: read_u64(val, 8)?,
                    });
                }
                APFS_TYPE_SYMLINK_TARGET => {
                    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    let target = String::from(
                        core::str::from_utf8(&val[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.symlinks.insert(oid, target);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    pub const fn transaction_xid(&self) -> u64 {
        self.xid
    }

    pub const fn cached_block_count(&self) -> usize {
        self.lru.len()
    }

    pub fn inode_count(&self) -> usize {
        self.inodes.len()
    }

    pub fn symlink_count(&self) -> usize {
        self.symlinks.len()
    }

    /// Exports every directory, symbolic link, and `(path, oid, mode, size_bytes)` regular file
    /// descriptor from the in-memory B-Tree catalog without reading a single file data block!
    pub fn export_catalog_entries(&self) -> Result<Vec<ApfsCatalogEntry>, ApfsError> {
        let mut out = Vec::new();
        collect_catalog_recursive(
            APFS_ROOT_DIR_OID,
            "",
            &self.inodes,
            &self.dir_entries,
            &self.symlinks,
            &mut out,
        )?;
        Ok(out)
    }

    /// Direct `O(log N)` streaming read of `[offset .. offset + dst.len()]` by `oid` through the LRU block cache!
    pub fn stream_read_oid_range(
        &mut self,
        oid: u64,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        let ino = self.inodes.get(&oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) != S_IFREG {
            return Err(ApfsError::NotARegularFile);
        }
        let fsize = ino.size_bytes as usize;
        if offset >= fsize || dst.is_empty() {
            return Ok(0);
        }
        let want = (fsize - offset).min(dst.len());
        dst[..want].fill(0);
        let ext_clone = self.extents.get(&oid).cloned().unwrap_or_default();
        for ext in ext_clone {
            let ext_start = ext.logical_off as usize;
            let ext_end = ext_start + (ext.length_bytes as usize);
            let req_end = offset + want;
            if ext_end <= offset || ext_start >= req_end {
                continue;
            }
            let ov_start = offset.max(ext_start);
            let ov_end = req_end.min(ext_end);
            let mut pos = ov_start;
            while pos < ov_end {
                let rel = pos - ext_start;
                let blk_idx = rel / APFS_BLOCK_SIZE;
                let blk_off = rel % APFS_BLOCK_SIZE;
                let take = (ov_end - pos).min(APFS_BLOCK_SIZE - blk_off);
                let blk = self.read_block_lru_ref(ext.phys_block + (blk_idx as u64))?;
                let dst_pos = pos - offset;
                dst[dst_pos..dst_pos + take].copy_from_slice(&blk[blk_off..blk_off + take]);
                pos += take;
            }
        }
        Ok(want)
    }

    /// Streams `[offset .. offset + dst.len()]` of `path` on demand through the LRU block cache!
    pub fn stream_read_range(
        &mut self,
        path: &str,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        let mut cur_oid = APFS_ROOT_DIR_OID;
        for comp in path.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            cur_oid = *self
                .dir_entries
                .get(&(cur_oid, String::from(comp)))
                .ok_or(ApfsError::NotFound)?;
        }
        self.stream_read_oid_range(cur_oid, offset, dst)
    }
}

enum BuilderItem {
    Dir {
        path: String,
    },
    File {
        path: String,
        mode: u16,
        data: Vec<u8>,
    },
    Symlink {
        path: String,
        target: String,
    },
}

pub struct ApfsImageBuilder {
    volume_name: String,
    xid: u64,
    multilevel_btree: bool,
    items: Vec<BuilderItem>,
}

impl ApfsImageBuilder {
    pub fn new(volume_name: &str, xid: u64) -> Self {
        Self {
            volume_name: String::from(volume_name),
            xid,
            multilevel_btree: false,
            items: Vec::new(),
        }
    }

    pub fn new_multilevel(volume_name: &str, xid: u64) -> Self {
        Self {
            volume_name: String::from(volume_name),
            xid,
            multilevel_btree: true,
            items: Vec::new(),
        }
    }

    pub fn add_dir(&mut self, path: &str) {
        self.items.push(BuilderItem::Dir {
            path: String::from(path),
        });
    }

    pub fn add_file(&mut self, path: &str, data: Vec<u8>) {
        self.add_file_with_mode(path, 0o755, data);
    }

    pub fn add_file_with_mode(&mut self, path: &str, perm_bits: u16, data: Vec<u8>) {
        self.items.push(BuilderItem::File {
            path: String::from(path),
            mode: S_IFREG | (perm_bits & 0o7777),
            data,
        });
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) {
        self.items.push(BuilderItem::Symlink {
            path: String::from(path),
            target: String::from(target),
        });
    }

    fn ensure_parent_chain(
        comps: &[&str],
        dirs: &mut BTreeMap<(u64, String), u64>,
        inodes: &mut Vec<ApfsInode>,
        next_oid: &mut u64,
    ) -> u64 {
        let mut cur_dir = APFS_ROOT_DIR_OID;
        for &dir_name in comps {
            let key = (cur_dir, String::from(dir_name));
            cur_dir = if let Some(&existing) = dirs.get(&key) {
                existing
            } else {
                let d_oid = *next_oid;
                *next_oid += 1;
                dirs.insert(key, d_oid);
                inodes.push(ApfsInode {
                    oid: d_oid,
                    parent_id: cur_dir,
                    mode: S_IFDIR | 0o755,
                    size_bytes: 0,
                });
                d_oid
            };
        }
        cur_dir
    }

    pub fn build(self) -> Vec<u8> {
        let mut data_blocks: Vec<[u8; APFS_BLOCK_SIZE]> = Vec::new();
        let mut next_oid: u64 = 16;
        let mut dirs: BTreeMap<(u64, String), u64> = BTreeMap::new();
        let mut inodes: Vec<ApfsInode> = vec![ApfsInode {
            oid: APFS_ROOT_DIR_OID,
            parent_id: 1,
            mode: S_IFDIR | 0o755,
            size_bytes: 0,
        }];
        let mut symlinks: Vec<(u64, String)> = Vec::new();
        // `(file_oid, data_block_rel_index, num_blks)` — shifted by `meta_blocks` once leaf count is known!
        let mut raw_extents: Vec<(u64, u64, u64)> = Vec::new();

        for item in self.items {
            match item {
                BuilderItem::Dir { path } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if !comps.is_empty() {
                        let _ = Self::ensure_parent_chain(&comps, &mut dirs, &mut inodes, &mut next_oid);
                    }
                }
                BuilderItem::Symlink { path, target } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if comps.is_empty() {
                        continue;
                    }
                    let cur_dir = Self::ensure_parent_chain(
                        &comps[..comps.len() - 1],
                        &mut dirs,
                        &mut inodes,
                        &mut next_oid,
                    );
                    let link_name = comps[comps.len() - 1];
                    let s_oid = next_oid;
                    next_oid += 1;
                    dirs.insert((cur_dir, String::from(link_name)), s_oid);
                    inodes.push(ApfsInode {
                        oid: s_oid,
                        parent_id: cur_dir,
                        mode: S_IFLNK | 0o777,
                        size_bytes: target.len() as u64,
                    });
                    symlinks.push((s_oid, target));
                }
                BuilderItem::File { path, mode, data } => {
                    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                    if comps.is_empty() {
                        continue;
                    }
                    let cur_dir = Self::ensure_parent_chain(
                        &comps[..comps.len() - 1],
                        &mut dirs,
                        &mut inodes,
                        &mut next_oid,
                    );
                    let file_name = comps[comps.len() - 1];
                    let f_oid = next_oid;
                    next_oid += 1;
                    dirs.insert((cur_dir, String::from(file_name)), f_oid);
                    inodes.push(ApfsInode {
                        oid: f_oid,
                        parent_id: cur_dir,
                        mode,
                        size_bytes: data.len() as u64,
                    });

                    if !data.is_empty() {
                        let rel_start = data_blocks.len() as u64;
                        let num_blks = (data.len() + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
                        for i in 0..num_blks {
                            let mut dblk = [0u8; APFS_BLOCK_SIZE];
                            let s = i * APFS_BLOCK_SIZE;
                            let e = (s + APFS_BLOCK_SIZE).min(data.len());
                            dblk[..e - s].copy_from_slice(&data[s..e]);
                            data_blocks.push(dblk);
                        }
                        raw_extents.push((f_oid, rel_start, num_blks as u64));
                    }
                }
            }
        }

        // Compute exact number of leaf blocks required (`num_inode_leaves` + `num_other_leaves`).
        // For small volumes (`<= ~100` inodes), `num_inode_leaves == 1` and `num_other_leaves == 1`,
        // preserving exact `meta_blocks = 9` compatibility with Stage M7..M21!
        let meta_blocks: usize = if self.multilevel_btree {
            let inode_rec_sizes: Vec<usize> = vec![4 + 8 + 26; inodes.len()];
            let mut other_rec_sizes: Vec<usize> =
                Vec::with_capacity(dirs.len() + symlinks.len() + raw_extents.len());
            for ((_, name), _) in &dirs {
                other_rec_sizes.push(4 + (9 + name.len()) + 8);
            }
            for (_, target) in &symlinks {
                other_rec_sizes.push(4 + 8 + (target.len() + 1));
            }
            for _ in &raw_extents {
                other_rec_sizes.push(4 + 16 + 16);
            }
            let n_ino_leaves = count_leaves_for_record_sizes(&inode_rec_sizes);
            let n_other_leaves = count_leaves_for_record_sizes(&other_rec_sizes);
            7 + n_ino_leaves + n_other_leaves
        } else {
            7
        };

        let extents: Vec<(u64, FileExtent)> = raw_extents
            .into_iter()
            .map(|(f_oid, rel_start, num_blks)| {
                (
                    f_oid,
                    FileExtent {
                        logical_off: 0,
                        length_bytes: num_blks * (APFS_BLOCK_SIZE as u64),
                        phys_block: (meta_blocks as u64) + rel_start,
                    },
                )
            })
            .collect();

        let total_blocks = meta_blocks + data_blocks.len();
        let mut flat = vec![0u8; total_blocks * APFS_BLOCK_SIZE];
        let write_blk = |flat_buf: &mut [u8], idx: usize, blk: &[u8; APFS_BLOCK_SIZE]| {
            let off = idx * APFS_BLOCK_SIZE;
            flat_buf[off..off + APFS_BLOCK_SIZE].copy_from_slice(blk);
        };

        let mut b0 = [0u8; APFS_BLOCK_SIZE];
        b0[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        b0[36..40].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b0[40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
        b0[160..168].copy_from_slice(&1u64.to_le_bytes());
        b0[184..192].copy_from_slice(&0x400u64.to_le_bytes());
        write_obj_header_and_sign(&mut b0, 1, self.xid, OBJECT_TYPE_NX_SUPERBLOCK);
        write_blk(&mut flat, 0, &b0);

        let mut b1 = [0u8; APFS_BLOCK_SIZE];
        b1[48..56].copy_from_slice(&2u64.to_le_bytes());
        write_obj_header_and_sign(&mut b1, 2, self.xid, OBJECT_TYPE_OMAP);
        write_blk(&mut flat, 1, &b1);

        let mut b2 = [0u8; APFS_BLOCK_SIZE];
        b2[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        b2[36..40].copy_from_slice(&1u32.to_le_bytes());
        b2[56..64].copy_from_slice(&0x400u64.to_le_bytes());
        b2[64..72].copy_from_slice(&self.xid.to_le_bytes());
        b2[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b2[80..88].copy_from_slice(&3u64.to_le_bytes());
        write_obj_header_and_sign(&mut b2, 3, self.xid, OBJECT_TYPE_BTREE);
        write_blk(&mut flat, 2, &b2);

        let mut b3 = [0u8; APFS_BLOCK_SIZE];
        b3[32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
        b3[128..136].copy_from_slice(&4u64.to_le_bytes());
        b3[136..144].copy_from_slice(&0x402u64.to_le_bytes());
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        b3[704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut b3, 0x400, self.xid, OBJECT_TYPE_FS);
        write_blk(&mut flat, 3, &b3);

        let mut b4 = [0u8; APFS_BLOCK_SIZE];
        b4[48..56].copy_from_slice(&5u64.to_le_bytes());
        write_obj_header_and_sign(&mut b4, 4, self.xid, OBJECT_TYPE_OMAP);
        write_blk(&mut flat, 4, &b4);

        let mut b5 = [0u8; APFS_BLOCK_SIZE];
        b5[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
        b5[36..40].copy_from_slice(&1u32.to_le_bytes());
        b5[56..64].copy_from_slice(&0x402u64.to_le_bytes());
        b5[64..72].copy_from_slice(&self.xid.to_le_bytes());
        b5[76..80].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        b5[80..88].copy_from_slice(&6u64.to_le_bytes());
        write_obj_header_and_sign(&mut b5, 5, self.xid, OBJECT_TYPE_BTREE);
        write_blk(&mut flat, 5, &b5);

        if self.multilevel_btree {
            let mut inode_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(inodes.len());
            for ino in &inodes {
                let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
                let mut v = [0u8; 26];
                v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
                v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
                v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
                v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
                inode_recs.push((hdr.to_le_bytes().to_vec(), v.to_vec()));
            }

            let mut other_recs: Vec<(Vec<u8>, Vec<u8>)> =
                Vec::with_capacity(dirs.len() + symlinks.len() + extents.len());
            for ((parent_oid, name), &child_oid) in &dirs {
                let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
                let mut k = Vec::with_capacity(9 + name.len());
                k.extend_from_slice(&hdr.to_le_bytes());
                k.extend_from_slice(name.as_bytes());
                k.push(0);
                other_recs.push((k, child_oid.to_le_bytes().to_vec()));
            }
            for (s_oid, target) in &symlinks {
                let hdr = *s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
                let mut v = Vec::with_capacity(target.len() + 1);
                v.extend_from_slice(target.as_bytes());
                v.push(0);
                other_recs.push((hdr.to_le_bytes().to_vec(), v));
            }
            for &(f_oid, ext) in &extents {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                other_recs.push((k.to_vec(), v.to_vec()));
            }

            let inode_leaves = pack_records_into_leaves(&inode_recs);
            let other_leaves = pack_records_into_leaves(&other_recs);
            assert_eq!(
                7 + inode_leaves.len() + other_leaves.len(),
                meta_blocks,
                "leaf block count must match precomputed meta_blocks"
            );

            let mut b6 = [0u8; APFS_BLOCK_SIZE];
            let mut cur6 = 56usize;
            let mut nk6 = 0u32;
            let mut next_leaf_pa = 7usize;

            for (first_k, mut leaf_blk) in inode_leaves.into_iter().chain(other_leaves.into_iter())
            {
                let paddr = next_leaf_pa as u64;
                next_leaf_pa += 1;
                write_obj_header_and_sign(
                    &mut leaf_blk,
                    paddr,
                    self.xid,
                    OBJECT_TYPE_BTREE_NODE,
                );
                write_blk(&mut flat, paddr as usize, &leaf_blk);
                push_kv_record(&mut b6, &mut cur6, &mut nk6, &first_k, &paddr.to_le_bytes())
                    .expect("root B-Tree index block holds up to 202 leaf pointers");
            }

            b6[32..34].copy_from_slice(&BTNODE_ROOT.to_le_bytes());
            b6[34..36].copy_from_slice(&1u16.to_le_bytes());
            b6[36..40].copy_from_slice(&nk6.to_le_bytes());
            write_obj_header_and_sign(&mut b6, 0x402, self.xid, OBJECT_TYPE_BTREE);
            write_blk(&mut flat, 6, &b6);
        } else {
            let mut b6 = [0u8; APFS_BLOCK_SIZE];
            let mut cursor = 56usize;
            let mut nkeys = 0u32;
            for ino in &inodes {
                let hdr = ino.oid | ((APFS_TYPE_INODE as u64) << 60);
                let k = hdr.to_le_bytes();
                let mut v = [0u8; 26];
                v[0..8].copy_from_slice(&ino.parent_id.to_le_bytes());
                v[8..16].copy_from_slice(&ino.oid.to_le_bytes());
                v[16..18].copy_from_slice(&ino.mode.to_le_bytes());
                v[18..26].copy_from_slice(&ino.size_bytes.to_le_bytes());
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            for ((parent_oid, name), &child_oid) in &dirs {
                let hdr = *parent_oid | ((APFS_TYPE_DIR_REC as u64) << 60);
                let mut k = Vec::with_capacity(9 + name.len());
                k.extend_from_slice(&hdr.to_le_bytes());
                k.extend_from_slice(name.as_bytes());
                k.push(0);
                let v = child_oid.to_le_bytes();
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            for (s_oid, target) in &symlinks {
                let hdr = *s_oid | ((APFS_TYPE_SYMLINK_TARGET as u64) << 60);
                let mut v = Vec::with_capacity(target.len() + 1);
                v.extend_from_slice(target.as_bytes());
                v.push(0);
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &hdr.to_le_bytes(), &v).unwrap();
            }
            for &(f_oid, ext) in &extents {
                let hdr = f_oid | ((APFS_TYPE_FILE_EXTENT as u64) << 60);
                let mut k = [0u8; 16];
                k[0..8].copy_from_slice(&hdr.to_le_bytes());
                k[8..16].copy_from_slice(&ext.logical_off.to_le_bytes());
                let mut v = [0u8; 16];
                v[0..8].copy_from_slice(&ext.length_bytes.to_le_bytes());
                v[8..16].copy_from_slice(&ext.phys_block.to_le_bytes());
                push_kv_record(&mut b6, &mut cursor, &mut nkeys, &k, &v).unwrap();
            }
            b6[32..34].copy_from_slice(&(BTNODE_ROOT | BTNODE_LEAF).to_le_bytes());
            b6[36..40].copy_from_slice(&nkeys.to_le_bytes());
            write_obj_header_and_sign(&mut b6, 0x402, self.xid, OBJECT_TYPE_BTREE);
            write_blk(&mut flat, 6, &b6);
        }

        for (i, dblk) in data_blocks.iter().enumerate() {
            write_blk(&mut flat, meta_blocks + i, dblk);
        }
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rxnu_storage::{
        build_gpt_disk_with_apfs_partition, parse_gpt_from_device, PartitionSlice, RamBlockDevice,
    };

    #[test]
    fn test_apfs_mount_fletcher64_and_nested_read() {
        let mut builder = ApfsImageBuilder::new("Macintosh HD", 42);
        builder.add_file("/sbin/launchd", b"LAUNCHD_MACHO_PAYLOAD".to_vec());
        builder.add_file(
            "/Library/LaunchDaemons/org.rxnu.gfx.plist",
            b"<plist><string>/sbin/gfx_compositor</string></plist>".to_vec(),
        );
        let mut raw = builder.build();

        let vol = ApfsVolume::mount_container_volume0(raw.clone()).expect("mount APFS volume");
        assert_eq!(vol.volume_name(), "Macintosh HD");
        assert_eq!(vol.transaction_xid(), 42);
        assert_eq!(
            vol.read_file("/sbin/launchd").unwrap(),
            b"LAUNCHD_MACHO_PAYLOAD"
        );
        assert_eq!(vol.export_all_files().unwrap().len(), 2);

        raw[3 * APFS_BLOCK_SIZE + 100] ^= 0x01;
        assert_eq!(
            ApfsVolume::mount_container_volume0(raw).err(),
            Some(ApfsError::ChecksumMismatch { block: 3 })
        );
    }

    #[test]
    fn test_apfs_multilevel_btree_and_cow_write_persistence() {
        let mut b = ApfsImageBuilder::new_multilevel("DataHD", 200);
        b.add_file("/etc/motd", b"Welcome to RXNU APFS M7!\n".to_vec());
        let apfs_img = b.build();

        let gpt_img = build_gpt_disk_with_apfs_partition("DataHD", &apfs_img, 24);
        let ram_disk = RamBlockDevice::from_bytes(gpt_img);
        let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
        let part = PartitionSlice::new(
            ram_disk.clone(),
            gpt.partitions[0].first_lba,
            gpt.partitions[0].last_lba,
        )
        .unwrap();

        let mut vol = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
        assert_eq!(vol.btree_height(), 2);
        assert_eq!(vol.transaction_xid(), 200);
        assert_eq!(
            vol.read_file("/etc/motd").unwrap(),
            b"Welcome to RXNU APFS M7!\n"
        );

        let new_xid = vol
            .commit_write_file_cow(
                "/var/db/rxnu_commit.log",
                b"COW_TX_COMMITTED_XID_201".to_vec(),
                Some(part.as_ref()),
            )
            .unwrap();
        assert_eq!(new_xid, 201);

        let remounted = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
        assert_eq!(remounted.transaction_xid(), 201);
        assert_eq!(remounted.btree_height(), 2);
        assert_eq!(
            remounted.read_file("/var/db/rxnu_commit.log").unwrap(),
            b"COW_TX_COMMITTED_XID_201"
        );
        assert_eq!(
            remounted.read_file("/etc/motd").unwrap(),
            b"Welcome to RXNU APFS M7!\n"
        );
    }

    #[test]
    fn test_apfs_space_manager_unlink_and_block_reuse() {
        let mut b = ApfsImageBuilder::new_multilevel("NvmeWorkHD", 400);
        b.add_file("/etc/nvme.conf", b"NVME_QUEUE_DEPTH=16\n".to_vec());
        let apfs_img = b.build();

        let gpt_img = build_gpt_disk_with_apfs_partition("RXNU NvmeWorkHD", &apfs_img, 64);
        let ram_disk = RamBlockDevice::from_bytes(gpt_img);
        let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
        let part = PartitionSlice::new(
            ram_disk.clone(),
            gpt.partitions[0].first_lba,
            gpt.partitions[0].last_lba,
        )
        .unwrap();

        let mut vol = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
        vol.commit_write_file_cow("/tmp/scratch.bin", vec![0xAB; 6000], Some(part.as_ref()))
            .unwrap();
        assert_eq!(vol.list_directory("/tmp").unwrap().len(), 1);

        vol.commit_unlink_file_cow("/tmp/scratch.bin", Some(part.as_ref()))
            .unwrap();
        assert_eq!(vol.read_file("/tmp/scratch.bin").err(), Some(ApfsError::NotFound));
        let (pool_len, reclaimed, reused_before) = vol.space_manager_stats();
        assert_eq!(pool_len, 2);
        assert_eq!(reclaimed, 2);
        assert_eq!(reused_before, 0);

        vol.commit_write_file_cow(
            "/var/log/nvme_audit.log",
            b"NVME_COW_REUSED_BLOCKS_OK".to_vec(),
            Some(part.as_ref()),
        )
        .unwrap();
        let (pool_after, _, reused_after) = vol.space_manager_stats();
        assert_eq!(pool_after, 0);
        assert_eq!(reused_after, 2);

        let cold = ApfsVolume::mount_from_block_device(part.as_ref()).unwrap();
        assert_eq!(cold.transaction_xid(), 403);
        assert_eq!(
            cold.read_file("/var/log/nvme_audit.log").unwrap(),
            b"NVME_COW_REUSED_BLOCKS_OK"
        );
        assert_eq!(
            cold.read_file("/etc/nvme.conf").unwrap(),
            b"NVME_QUEUE_DEPTH=16\n"
        );
    }

    #[test]
    fn test_generate_m7_qemu_sata_disk_image() {
        let mut b = ApfsImageBuilder::new_multilevel("DataHD", 200);
        b.add_file(
            "/etc/storage.conf",
            b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n".to_vec(),
        );
        let apfs_img = b.build();
        let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU DataHD", &apfs_img, 48);
        if gpt_disk.len() < 4096 * 512 {
            gpt_disk.resize(4096 * 512, 0);
        }
        if let Ok(out_path) = std::env::var("RXNU_WRITE_M7_DISK") {
            std::fs::write(out_path, &gpt_disk).expect("write M7 SATA GPT disk image");
        }
    }

    #[test]
    fn test_generate_m12_qemu_nvme_disk_image() {
        let mut b = ApfsImageBuilder::new_multilevel("NvmeWorkHD", 400);
        b.add_file(
            "/etc/nvme.conf",
            b"STORAGE_BACKEND=PCIE_NVME_VTD_DID3_MSIX32_M12\n".to_vec(),
        );
        let apfs_img = b.build();
        let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU NvmeWorkHD", &apfs_img, 96);
        if gpt_disk.len() < 8192 * 512 {
            gpt_disk.resize(8192 * 512, 0);
        }
        if let Ok(out_path) = std::env::var("RXNU_WRITE_M12_NVME_DISK") {
            std::fs::write(out_path, &gpt_disk).expect("write M12 NVMe GPT disk image");
        }
    }

    #[test]
    fn test_apfs_streaming_volume_zero_full_ram_copy() {
        let mut b = ApfsImageBuilder::new_multilevel("StreamHD", 500);
        let mut big = vec![0u8; 40_960];
        for (i, byte) in big.iter_mut().enumerate() {
            *byte = ((i * 7 + 3) & 0xFF) as u8;
        }
        b.add_file("/var/big_stream.bin", big.clone());
        let apfs_img = b.build();
        let gpt_img = build_gpt_disk_with_apfs_partition("StreamHD", &apfs_img, 128);
        let ram_disk = RamBlockDevice::from_bytes(gpt_img);
        let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
        let part = PartitionSlice::new(
            ram_disk,
            gpt.partitions[0].first_lba,
            gpt.partitions[0].last_lba,
        )
        .unwrap();

        let mut sv = ApfsStreamingVolume::open_streaming(part).unwrap();
        assert_eq!(sv.volume_name(), "StreamHD");
        assert!(sv.cached_block_count() <= 9);
        let mut win = [0u8; 512];
        let n = sv.stream_read_range("/var/big_stream.bin", 12_000, &mut win).unwrap();
        assert_eq!(n, 512);
        assert_eq!(&win[..], &big[12_000..12_512]);
        let _ = sv.stream_read_range("/var/big_stream.bin", 12_000, &mut win).unwrap();
        assert!(sv.cache_hits >= 1);
    }

    #[test]
    fn test_apfs_symlinks_and_multi_leaf_btree_scaling() {
        let mut b = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2200);
        b.add_symlink("/etc", "private/etc");
        b.add_symlink("/tmp", "private/tmp");
        b.add_symlink("/var", "private/var");
        for idx in 0..240u32 {
            let p = alloc::format!("/usr/lib/system/libtest_{:03}.dylib", idx);
            let payload = alloc::format!("MACHO_DYLIB_PAYLOAD_{:03}", idx).into_bytes();
            b.add_file_with_mode(&p, 0o755, payload);
        }
        for idx in 0..95u32 {
            let lp = alloc::format!("/usr/lib/libalias_{:03}.dylib", idx);
            let lt = alloc::format!("system/libtest_{:03}.dylib", idx);
            b.add_symlink(&lp, &lt);
        }

        let apfs_img = b.build();
        let vol = ApfsVolume::mount_container_volume0(apfs_img.clone()).unwrap();
        assert_eq!(vol.volume_name(), "macOSBaseHD");
        assert_eq!(vol.btree_height(), 2);
        assert_eq!(vol.read_symlink("/etc").unwrap(), "private/etc");
        assert_eq!(
            vol.read_symlink("/usr/lib/libalias_094.dylib").unwrap(),
            "system/libtest_094.dylib"
        );
        assert_eq!(
            vol.read_file("/usr/lib/system/libtest_239.dylib").unwrap(),
            b"MACHO_DYLIB_PAYLOAD_239"
        );

        let gpt_img = build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 128);
        let ram_disk = RamBlockDevice::from_bytes(gpt_img);
        let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
        let part = PartitionSlice::new(
            ram_disk,
            gpt.partitions[0].first_lba,
            gpt.partitions[0].last_lba,
        )
        .unwrap();

        let mut sv = ApfsStreamingVolume::open_streaming(part).unwrap();
        assert_eq!(sv.symlink_count(), 98);
        let catalog = sv.export_catalog_entries().unwrap();
        let reg_cnt = catalog
            .iter()
            .filter(|e| matches!(e, ApfsCatalogEntry::RegularFile { .. }))
            .count();
        let sym_cnt = catalog
            .iter()
            .filter(|e| matches!(e, ApfsCatalogEntry::Symlink { .. }))
            .count();
        assert_eq!(reg_cnt, 240);
        assert_eq!(sym_cnt, 98);

        let entry239 = catalog
            .iter()
            .find_map(|e| match e {
                ApfsCatalogEntry::RegularFile { path, oid, .. }
                    if path == "/usr/lib/system/libtest_239.dylib" =>
                {
                    Some(*oid)
                }
                _ => None,
            })
            .unwrap();
        let mut buf = [0u8; 23];
        let n = sv.stream_read_oid_range(entry239, 0, &mut buf).unwrap();
        assert_eq!(n, 23);
        assert_eq!(&buf, b"MACHO_DYLIB_PAYLOAD_239");
    }
}
