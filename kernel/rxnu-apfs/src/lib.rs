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
pub mod cow_clone_snapshot;
mod cow_commit;
mod cow_ops;
pub mod decmpfs;
mod decmpfs_codecs;
pub mod hash;
pub mod native_btree;
mod native_btree_build;
pub mod native_checkpoint;
mod native_cow;
mod native_cow_ops;
pub mod native_format;
pub mod native_fs_records;
mod native_fs_records_ext;
pub mod native_spaceman;
pub mod native_volume;
mod native_volume_cache;
mod native_volume_read;
mod streaming_builder;

pub use block_cache::StreamingBlockCache;
pub use consts::*;
pub use cow_clone_snapshot::{
    ApfsSnapshot, ApfsSnapshotRegistry, CloneInodeRecord, CowExtentTable, PhysExtent,
    SnapshotListEntry,
};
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
