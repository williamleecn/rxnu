#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-apfs` (`RXNU-APFS-Lite`) — 100% `#![forbid(unsafe_code)]` RXNU-native CoW B-Tree container filesystem (for genuine Apple disk images, see `rxnu-hfsplus` TN1150 HFS+ v4).
//! symbolic link (`S_IFLNK` / `APFS_TYPE_SYMLINK_TARGET`), dynamic multi-leaf B-Tree splitter,
//! Space Manager block recycler, and Copy-on-Write (`CoW`) transactional volume driver:
//! - `obj_phys_t` (32-byte header with live **Fletcher-64** checksum over `[8..4096]`)
//! - `nx_superblock_t` (`NX_MAGIC = 0x4253_584E` `"NXSB"`, block 0)
//! - `omap_phys_t` + internal/leaf B-Tree (`(oid, xid) -> paddr` object map resolution)
//! - `apfs_superblock_t` (`APFS_MAGIC = 0x4253_5041` `"APSB"`, volume name at `+0x2C0`)
//! - Multi-level FS Root B-Tree (`BTNODE_ROOT` internal index nodes -> dynamic `N` `BTNODE_LEAF` leaf nodes)
//! - Native symbolic links (`S_IFLNK = 0o120000`, `APFS_TYPE_SYMLINK_TARGET = 10`) & zero-data-read catalog export
//! - Space Manager reclaimed-block recycler (`reclaimed_pool` + post-commit `meta_reclaimed_pool`)
//! - Crash-consistent Copy-on-Write (`CoW`, `xid -> xid + 1`) file create/overwrite/unlink flushed to `BlockDevice`!

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_storage::BlockDevice;

pub mod block_cache;
pub mod consts;
mod cow_ops;
pub mod decmpfs;
pub mod hash;
pub mod native_btree;
mod native_btree_build;
pub mod native_checkpoint;
mod native_cow;
mod native_cow_ops;
pub mod native_format;
pub mod native_fs_records;
pub mod native_spaceman;
pub mod native_volume;
mod streaming_builder;

pub use block_cache::StreamingBlockCache;
pub use consts::*;
pub use native_fs_records::{
    FsDirRec, FsDstream, FsFileExtent, FsInodeVal, FsXattr, FsXattrPayload, PhysExtentRef,
};
pub use native_spaceman::{
    format_native_apfs_container, is_native_apfs_block0, NativeSpaceman, NxSuperblock,
};
pub use native_volume::{
    ApfsDirEntry, ApfsNodeInfo, ApfsNodeKind, NativeApfsContainer, NativeApfsVolume,
    NativeApfsVolumeInfo, NativeApsb,
};
pub use streaming_builder::{ApfsImageBuilder, ApfsStreamingVolume};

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
    AlreadyExists,
    DirectoryNotEmpty,
    IsADirectory,
    ReadOnly,
    InvalidPath,
}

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

mod btree_pack;
pub use btree_pack::fletcher64_apfs;
use btree_pack::*;

#[derive(Debug, Clone)]
pub struct ApfsInode {
    pub oid: u64,
    pub parent_id: u64,
    pub mode: u16,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FileExtent {
    pub(crate) logical_off: u64,
    pub(crate) length_bytes: u64,
    pub(crate) phys_block: u64,
}

pub struct ApfsVolume {
    pub(crate) blocks: Vec<u8>,
    pub(crate) block_count: u64,
    pub(crate) used_blocks: u64,
    pub(crate) btree_height: u16,
    pub(crate) next_oid: u64,
    pub(crate) volume_name: String,
    pub(crate) volume_role: u16,
    pub(crate) xid: u64,
    pub(crate) inodes: BTreeMap<u64, ApfsInode>,
    pub(crate) dir_entries: BTreeMap<(u64, String), u64>,
    pub(crate) extents: BTreeMap<u64, Vec<FileExtent>>,
    pub(crate) symlinks: BTreeMap<u64, String>,
    pub(crate) xattrs: BTreeMap<(u64, String), Vec<u8>>,
    pub(crate) reclaimed_pool: Vec<u64>,
    pub(crate) meta_reclaimed_pool: Vec<u64>,
    pub(crate) active_meta_blocks: Vec<u64>,
    pub(crate) reclaimed_blocks_total: u64,
    pub(crate) reused_blocks_total: u64,
}

impl ApfsVolume {
    fn get_verified_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        let start = (paddr as usize).saturating_mul(APFS_BLOCK_SIZE);
        if paddr >= self.block_count || start.saturating_add(APFS_BLOCK_SIZE) > self.blocks.len() {
            return Err(ApfsError::InvalidImageSize);
        }
        let blk = &self.blocks[start..start + APFS_BLOCK_SIZE];
        let stored = read_u64(blk, 0)?;
        let calc = fletcher64_apfs(&blk[8..]);
        if stored != calc {
            return Err(ApfsError::ChecksumMismatch { block: paddr });
        }
        Ok(blk)
    }

    fn get_raw_data_block(&self, paddr: u64) -> Result<&[u8], ApfsError> {
        let start = (paddr as usize).saturating_mul(APFS_BLOCK_SIZE);
        if paddr >= self.block_count || start.saturating_add(APFS_BLOCK_SIZE) > self.blocks.len() {
            return Err(ApfsError::InvalidImageSize);
        }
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

        let read_blocks = nx_block_count.min(max_dev_blocks).max(1) as usize;
        let mut image = vec![0u8; read_blocks * APFS_BLOCK_SIZE];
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
        mounted.block_count = cap_blocks;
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
            volume_role: APFS_VOL_ROLE_NONE,
            xid: 0,
            inodes: BTreeMap::new(),
            dir_entries: BTreeMap::new(),
            extents: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            xattrs: BTreeMap::new(),
            reclaimed_pool: Vec::new(),
            meta_reclaimed_pool: Vec::new(),
            active_meta_blocks: Vec::new(),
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
        let vol_role = {
            let spec_role = read_u16(apsb, APSB_ROLE_OFFSET)?;
            if spec_role != 0 {
                spec_role
            } else {
                read_u16(apsb, LEGACY_APSB_ROLE_OFFSET)?
            }
        };
        let raw_name = &apsb[704..960];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(raw_name.len());
        let vol_name =
            String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFSVolume"));

        let root_tree_paddr = vol.lookup_omap(vol_omap_paddr, root_tree_virt_oid)?;
        vol.volume_name = vol_name;
        vol.volume_role = vol_role;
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
                APFS_TYPE_XATTR => {
                    if key.len() < 10 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let name_raw = &key[8..];
                    let end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
                    let attr_name = String::from(
                        core::str::from_utf8(&name_raw[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.xattrs.insert((oid, attr_name), val.to_vec());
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
    pub const fn total_blocks(&self) -> u64 {
        self.block_count
    }

    #[inline]
    pub const fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.block_count
            .saturating_sub(self.used_blocks)
            .saturating_add(self.reclaimed_pool.len() as u64)
            .saturating_add(self.meta_reclaimed_pool.len() as u64)
    }

    #[inline]
    pub fn inode_count(&self) -> u64 {
        self.inodes.len() as u64
    }

    #[inline]
    pub const fn volume_role(&self) -> u16 {
        self.volume_role
    }

    #[inline]
    pub fn set_volume_role(&mut self, role: u16) {
        self.volume_role = role;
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

    pub(crate) fn alloc_cow_block(&mut self, cursor: &mut u64) -> Result<u64, ApfsError> {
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

    pub(crate) fn alloc_cow_meta_block(&mut self, cursor: &mut u64) -> Result<u64, ApfsError> {
        if let Some(reused_pa) = self.reclaimed_pool.pop() {
            self.reused_blocks_total += 1;
            return Ok(reused_pa);
        }
        if let Some(reused_meta_pa) = self.meta_reclaimed_pool.pop() {
            return Ok(reused_meta_pa);
        }
        if *cursor >= self.block_count {
            return Err(ApfsError::NoSpace);
        }
        let pa = *cursor;
        *cursor += 1;
        Ok(pa)
    }

    pub(crate) fn collect_extent_blocks(ext_list: &[FileExtent]) -> Vec<u64> {
        let mut out = Vec::new();
        for ext in ext_list {
            let blks = ((ext.length_bytes as usize) + APFS_BLOCK_SIZE - 1) / APFS_BLOCK_SIZE;
            for i in 0..blks {
                out.push(ext.phys_block + (i as u64));
            }
        }
        out
    }

    pub(crate) fn commit_metadata_tree_cow(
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
        for ((x_oid, attr_name), val) in &self.xattrs {
            let hdr = *x_oid | ((APFS_TYPE_XATTR as u64) << 60);
            let mut k = Vec::with_capacity(9 + attr_name.len());
            k.extend_from_slice(&hdr.to_le_bytes());
            k.extend_from_slice(attr_name.as_bytes());
            k.push(0);
            other_recs.push((k, val.clone()));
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

        let mut new_meta_blocks: Vec<u64> = Vec::with_capacity(12);
        let mut root_idx = [0u8; APFS_BLOCK_SIZE];
        let mut cur_r = 56usize;
        let mut nk_r = 0u32;

        for (first_k, mut leaf_blk) in inode_leaves {
            let leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
            new_meta_blocks.push(leaf_pa);
            write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
            dirty_blocks.push((leaf_pa, leaf_blk));
        }
        if !other_recs.is_empty() {
            for (first_k, mut leaf_blk) in other_leaves {
                let leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
                new_meta_blocks.push(leaf_pa);
                write_obj_header_and_sign(&mut leaf_blk, leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
                push_kv_record(&mut root_idx, &mut cur_r, &mut nk_r, &first_k, &leaf_pa.to_le_bytes())?;
                dirty_blocks.push((leaf_pa, leaf_blk));
            }
        } else {
            let unused_leaf_pa = self.alloc_cow_meta_block(alloc_cursor)?;
            new_meta_blocks.push(unused_leaf_pa);
            let mut empty_leaf = [0u8; APFS_BLOCK_SIZE];
            empty_leaf[32..34].copy_from_slice(&BTNODE_LEAF.to_le_bytes());
            write_obj_header_and_sign(&mut empty_leaf, unused_leaf_pa, new_xid, OBJECT_TYPE_BTREE_NODE);
            dirty_blocks.push((unused_leaf_pa, empty_leaf));
        }

        let root_idx_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.push(root_idx_pa);
        root_idx[32..34].copy_from_slice(&BTNODE_ROOT.to_le_bytes());
        root_idx[34..36].copy_from_slice(&1u16.to_le_bytes());
        root_idx[36..40].copy_from_slice(&nk_r.to_le_bytes());
        write_obj_header_and_sign(&mut root_idx, 0x402, new_xid, OBJECT_TYPE_BTREE);
        dirty_blocks.push((root_idx_pa, root_idx));

        let vol_omap_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let vol_omap_tree_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let apsb_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.extend_from_slice(&[vol_omap_pa, vol_omap_tree_pa, apsb_pa]);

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
        apsb[APSB_ROLE_OFFSET..APSB_ROLE_OFFSET + 2].copy_from_slice(&self.volume_role.to_le_bytes());
        apsb[LEGACY_APSB_ROLE_OFFSET..LEGACY_APSB_ROLE_OFFSET + 2]
            .copy_from_slice(&self.volume_role.to_le_bytes());
        let vnb = self.volume_name.as_bytes();
        let vn_len = vnb.len().min(255);
        apsb[704..704 + vn_len].copy_from_slice(&vnb[..vn_len]);
        write_obj_header_and_sign(&mut apsb, 0x400, new_xid, OBJECT_TYPE_FS);

        dirty_blocks.push((vol_omap_pa, vol_omap));
        dirty_blocks.push((vol_omap_tree_pa, vol_omap_tree));
        dirty_blocks.push((apsb_pa, apsb));

        let nx_omap_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        let nx_omap_tree_pa = self.alloc_cow_meta_block(alloc_cursor)?;
        new_meta_blocks.extend_from_slice(&[nx_omap_pa, nx_omap_tree_pa]);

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

        for &(pa, ref blk) in &dirty_blocks {
            let off = (pa as usize) * APFS_BLOCK_SIZE;
            if off + APFS_BLOCK_SIZE > self.blocks.len() {
                self.blocks.resize(off + APFS_BLOCK_SIZE, 0);
            }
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

        let prev_meta = core::mem::replace(&mut self.active_meta_blocks, new_meta_blocks);
        if !prev_meta.is_empty() {
            self.meta_reclaimed_pool.extend(prev_meta);
        }
        if !pending_reclaim.is_empty() {
            self.reclaimed_blocks_total += pending_reclaim.len() as u64;
            self.reclaimed_pool.extend(pending_reclaim);
        }

        Ok(new_xid)
    }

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

        let total_pool = (self.reclaimed_pool.len() + self.meta_reclaimed_pool.len()) as u64;
        let fresh_needed = ((data_blks as u64) + 8).saturating_sub(total_pool);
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

        let total_pool = (self.reclaimed_pool.len() + self.meta_reclaimed_pool.len()) as u64;
        let fresh_needed = 8u64.saturating_sub(total_pool);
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

pub const STREAMING_LRU_CAPACITY_BLOCKS: usize = 128;
